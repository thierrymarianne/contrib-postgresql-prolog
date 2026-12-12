:- module(postgresql, [connect/6, query/3, query/4, sql/3, row_step/2, message_sync_step/2, get_bytes/2]).

:- use_module(library(lists)).
:- use_module(library(charsio)).
:- use_module(library(sockets)).
:- use_module(library(reif)).
:- use_module(library(dif)).


:- use_module(messages).
% scram.pl pulls in library(crypto), which is costly to load eagerly for
% the many sessions that never reach a SCRAM handshake.
% Load scram lazily, but anchor its path at compile time so the resolution
% does not depend on the consumer's runtime CWD (a regression we hit when
% this package is vendored as a submodule -- see
% tests/scram_handshake_cwd_independence_test.pl).
:- use_module(sql_query).
:- use_module(types).

:- dynamic(scram_module_path/1).

capture_scram_module_path :-
    catch(
        ( prolog_load_context(directory, Dir),
          atom_concat(Dir, '/scram.pl', Path),
          assertz(scram_module_path(Path)) ),
        _,
        true
    ).
:- initialization(capture_scram_module_path).

connect(User, Password, Host, Port, Database, postgresql(Stream)) :-
    host_atom(Host, HostAtom),
    socket_client_open(HostAtom:Port, Stream, [type(binary)]),
    startup_message(User, Database, BytesStartup),
    put_bytes(Stream, BytesStartup),
    do_authenticate(Stream, User, Password),
    flush_bytes(Stream).

% Dispatch on the server's AuthenticationRequest method.
do_authenticate(Stream, User, Password) :-
    get_bytes(Stream, BytesAuth),
    auth_method(BytesAuth, Method),
    handle_auth(Method, Stream, User, Password).

handle_auth(ok, _, _, _).
handle_auth(password, Stream, _, Password) :-
    password_message(Password, BytesPassword),
    put_bytes(Stream, BytesPassword),
    get_bytes(Stream, BytesOk),
    auth_ok_message(BytesOk).
handle_auth(sasl(Mechanisms), Stream, User, Password) :-
    scram_module_path(Path),
    use_module(Path, [do_scram_sha_256_after_offer/3]),
    if_(memberd_t("SCRAM-SHA-256", Mechanisms),
        ( scram:do_scram_sha_256_after_offer(Stream, User, Password),
          get_bytes(Stream, BytesOk),
          auth_ok_message(BytesOk)
        ),
        throw(unsupported_sasl_mechanisms(Mechanisms))
    ).

% A host given as an atom is used as it stands; one given as chars is
% converted. An atom and a non-empty list are different types, so these
% clauses are mutually exclusive without a guard between them.
host_atom(Host, Host) :-
    atom(Host).
host_atom([C|Cs], HostAtom) :-
    atom_chars(HostAtom, [C|Cs]).

flush_bytes(Stream) :-
    get_bytes(Stream, Bytes),
    flush_bytes_(Bytes, Stream).

% Drain until ReadyForQuery ('Z'), dispatching on the type byte.
flush_bytes_([90|_], _Stream).
flush_bytes_([B|_], Stream) :-
    B =\= 90,
    flush_bytes(Stream).

%% async_message_type(?Type)
%
% ParameterStatus, NoticeResponse and NotificationResponse may arrive at
% ANY point in a session, not only where a response is expected -- see
% "Asynchronous Operations" in the protocol documentation. A client must
% accept and ignore them wherever they appear.
%
% Not doing so is what desynced a connection for good: an unrecognised
% message left the REST of that response in the socket, so the next query
% read a stale one. `SET application_name = ...` is enough to trigger it,
% application_name being a reportable GUC, while `SET synchronous_commit`
% is not reportable and never broke anything -- which is why the fault
% looked intermittent.
async_message_type(83).         % 'S' ParameterStatus
async_message_type(78).         % 'N' NoticeResponse
async_message_type(65).         % 'A' NotificationResponse

%% message_sync_step(+Bytes, -Step)
%
% async for a message the server may interject, sync for one belonging to
% the response being read. Total and deterministic over the type byte: the
% guards on the second clause make the two mutually exclusive, so no
% if-then-else and no negation.
message_sync_step([T|_], async) :-
    async_message_type(T).
message_sync_step([T|_], sync) :-
    T =\= 83,
    T =\= 78,
    T =\= 65.

%% get_sync_bytes(+Stream, -Bytes)
%
% The next message that is part of the response, skipping any asynchronous
% message before it.
get_sync_bytes(Stream, Bytes) :-
    get_bytes(Stream, Bytes0),
    get_sync_bytes_(Bytes0, Stream, Bytes).

get_sync_bytes_(Bytes0, Stream, Bytes) :-
    message_sync_step(Bytes0, Step),
    sync_step_bytes(Step, Bytes0, Stream, Bytes).

sync_step_bytes(async, _Bytes0, Stream, Bytes) :-
    get_sync_bytes(Stream, Bytes).
sync_step_bytes(sync, Bytes, _Stream, Bytes).


% Result is unified only once the exchange is over. Threading the
% caller's own term through the response dispatchers let a bound pattern
% drive the parse: when it did not match the rows, the dispatcher clause
% FAILED, control fell to the catch-all, and a complete, fully drained
% response was reported as a wire fault -- taking a healthy connection
% down with it. See tests/result_pattern_witness.pl.
query(postgresql(Stream), Query, Result) :-
    query_message(Query, BytesQuery),
    put_bytes(Stream, BytesQuery),
    get_sync_bytes(Stream, BytesResponse),
    try_query_response(Stream, BytesResponse, Response),
    Result = Response.

% after a query message, the following messages can be received
% - CommandComplete
% - RowDescription -> N DataRow
% - EmptyQueryResponse
% - ErrorResponse
% - NoticeResponse
% and then a ReadyForQuery message
%% response_step(+Bytes, -Step)
%
% What a response message is, from its type byte alone. Total and
% deterministic: the guards on the last clause make the clauses mutually
% exclusive, so a dispatcher built on this leaves NO choicepoint.
%
% That absence is the fix for the fault behind the weaving-the-web import.
% The dispatchers used to try one clause after another, and the first
% clause of try_execute_response/3 carried no cut, so even a completely
% successful exchange left a choicepoint behind it. When a caller's LATER
% goal failed -- an ordinary thing in Prolog -- backtracking re-entered
% the dispatcher, re-interpreted a response whose bytes had already been
% consumed, fell through to the catch-all and threw
%
%     wire_silent_failure(unexpected_execute_response([68,...]))
%
% naming a DataRow that was perfectly valid, and closing a connection that
% was perfectly healthy. Every later query on it then raised
% existence_error(stream, _) from put_byte/2. Tracing the exchange shows
% 49 50 68 67 90 -- ParseComplete, BindComplete, DataRow, CommandComplete,
% ReadyForQuery: nothing was ever wrong with the wire.
%
% See tests/result_pattern_witness.pl.
response_step([49|_], parse_complete).          % '1' ParseComplete
response_step([50|_], bind_complete).           % '2' BindComplete
response_step([67|_], command_complete).        % 'C' CommandComplete
response_step([68|_], data_row).                % 'D' DataRow
response_step([69|_], error).                   % 'E' ErrorResponse
response_step([73|_], empty_query).             % 'I' EmptyQueryResponse
response_step([84|_], row_description).         % 'T' RowDescription
response_step([90|_], ready_for_query).         % 'Z' ReadyForQuery
response_step([B|_], unexpected(B)) :-
    B =\= 49,
    B =\= 50,
    B =\= 67,
    B =\= 68,
    B =\= 69,
    B =\= 73,
    B =\= 84,
    B =\= 90.

% NoticeResponse never reaches these dispatchers: get_sync_bytes/2 filters
% it, with ParameterStatus and NotificationResponse, as asynchronous.

%% ready_for_query_checked(+Stream, +Bytes)
%
% query/3 and query/4 must succeed or throw, NEVER fail. Their caller's
% recovery -- close the connection, open a fresh one, retry once -- is
% driven by exceptions, so a silent failure leaves it nothing to react to
% and the failure propagates until some unrelated predicate aborts. A
% response that does not end in ReadyForQuery is therefore reported, with
% the bytes that arrived instead, rather than merely failing.
%
% Dispatch is on response_step/2, so this is deterministic: it leaves no
% choicepoint that a caller's later failure could back into.
ready_for_query_checked(Stream, Bytes) :-
    response_step(Bytes, Step),
    ready_for_query_step(Step, Stream, Bytes).

ready_for_query_step(ready_for_query, _Stream, _Bytes).
ready_for_query_step(Step, Stream, Bytes) :-
    not_ready_for_query_step(Step),
    wire_fail(Stream, expected_ready_for_query(Bytes)).

not_ready_for_query_step(parse_complete).
not_ready_for_query_step(bind_complete).
not_ready_for_query_step(command_complete).
not_ready_for_query_step(data_row).
not_ready_for_query_step(error).
not_ready_for_query_step(empty_query).
not_ready_for_query_step(row_description).
not_ready_for_query_step(unexpected(_)).

try_query_response(Stream, BytesResponse, Result) :-
    response_step(BytesResponse, Step),
    query_response(Step, Stream, BytesResponse, Result).

query_response(command_complete, Stream, _Bytes, Result) :-
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_checked(Stream, BytesEnd),
    Result = ok.

query_response(row_description, Stream, Bytes, Result) :-
    row_description_message(ColumnsDescription, Bytes),
    get_sync_bytes(Stream, BytesData),
    get_data_rows(Stream, ColumnsData, BytesData),
    Result = data(ColumnsDescription, ColumnsData).

query_response(empty_query, Stream, _Bytes, Result) :-
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_checked(Stream, BytesEnd),
    Result = [].

query_response(error, Stream, Bytes, Result) :-
    error_message(Error, Bytes),
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_checked(Stream, BytesEnd),
    Result = error(Error).

query_response(Step, Stream, Bytes, _Result) :-
    unexpected_query_step(Step),
    wire_fail(Stream, unexpected_query_response(Bytes)).

unexpected_query_step(parse_complete).
unexpected_query_step(bind_complete).
unexpected_query_step(data_row).
unexpected_query_step(ready_for_query).
unexpected_query_step(unexpected(_)).

% The simple-query row loop, dispatched through the same total row_step/2
% as the extended one: a NoticeResponse between rows used to match neither
% clause, which failed the loop after bytes had left the socket.
get_data_rows(Stream, Columns, BytesData) :-
    row_step(BytesData, Step),
    get_data_rows_(Step, Stream, Columns, BytesData).

get_data_rows_(skip, Stream, Columns, _BytesData) :-
    get_sync_bytes(Stream, BytesData0),
    get_data_rows(Stream, Columns, BytesData0).

get_data_rows_(row, Stream, Columns, BytesData) :-
    data_row_outcome(BytesData, Outcome),
    row_outcome(Outcome, Stream, Columns, BytesData).

get_data_rows_(done, Stream, [], BytesData) :-
    command_complete_message(BytesData),
    get_sync_bytes(Stream, BytesData0),
    ready_for_query_checked(Stream, BytesData0).

get_data_rows_(error, Stream, _Columns, BytesData) :-
    error_message(Error, BytesData),
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_checked(Stream, BytesEnd),
    throw(wire_row_error(Error)).

get_data_rows_(unexpected(B), Stream, _Columns, BytesData) :-
    wire_fail(Stream, unexpected_row_message(B, BytesData)).

% data_row_outcome/2 is total over a DataRow, so its two outcomes are
% ordinary clauses here: no if-then-else, and no failure that could
% backtrack into a sibling of the caller once bytes have left the socket.
row_outcome(columns(Column), Stream, [Column|Columns], _BytesData) :-
    get_sync_bytes(Stream, BytesData0),
    get_data_rows(Stream, Columns, BytesData0).
row_outcome(malformed, Stream, _Columns, BytesData) :-
    wire_fail(Stream, malformed_data_row(BytesData)).

% Extended Query. Safer
% As for query/3: the rows are read into a fresh variable, so a caller's
% pattern cannot constrain the parse. A mismatch is then an ordinary
% failure of query/4 and the connection stays usable.
query(postgresql(Stream), Query, Params, Result) :-
    length(Params, NumberParams),
    parse_message(Query, NumberParams, QueryBytes),
    put_bytes(Stream, QueryBytes),
    flush_message(FlushBytes),
    put_bytes(Stream, FlushBytes),
    get_sync_bytes(Stream, ResponseBytes),
    try_parse_response(Stream, ResponseBytes, Params, Response),
    Result = Response.

try_parse_response(Stream, BytesData, Params, Result) :-
    response_step(BytesData, Step),
    parse_response(Step, Stream, BytesData, Params, Result).

parse_response(parse_complete, Stream, _Bytes, Params, Result) :-
    bind_message(Params, BindBytes),
    put_bytes(Stream, BindBytes),
    flush_message(FlushBytes),
    put_bytes(Stream, FlushBytes),
    get_sync_bytes(Stream, ResponseBytes),
    try_bind_response(Stream, ResponseBytes, Result).

parse_response(error, Stream, Bytes, _Params, Result) :-
    error_message(Error, Bytes),
    sync_message(SyncBytes),
    put_bytes(Stream, SyncBytes),
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_checked(Stream, BytesEnd),
    Result = error(Error).

parse_response(Step, Stream, Bytes, _Params, _Result) :-
    unexpected_parse_step(Step),
    wire_fail(Stream, unexpected_parse_response(Bytes)).

unexpected_parse_step(bind_complete).
unexpected_parse_step(command_complete).
unexpected_parse_step(data_row).
unexpected_parse_step(empty_query).
unexpected_parse_step(row_description).
unexpected_parse_step(ready_for_query).
unexpected_parse_step(unexpected(_)).

try_bind_response(Stream, BytesData, Result) :-
    response_step(BytesData, Step),
    bind_response(Step, Stream, BytesData, Result).

bind_response(bind_complete, Stream, _Bytes, Result) :-
    execute_message(ExecuteBytes),
    put_bytes(Stream, ExecuteBytes),
    flush_message(FlushBytes),
    put_bytes(Stream, FlushBytes),
    get_sync_bytes(Stream, ResponseBytes),
    try_execute_response(Stream, ResponseBytes, Result).

% A server-side error at the BIND step must be reported, not dropped: it
% is what lets the count(*) dedup probe carry a labelled pg_error/1 the
% caller already handles, instead of being routed through
% pg_query_silently_failed/2 + record_skipped_post/3.
bind_response(error, Stream, Bytes, Result) :-
    error_message(Error, Bytes),
    sync_message(SyncBytes),
    put_bytes(Stream, SyncBytes),
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_checked(Stream, BytesEnd),
    Result = error(Error).

bind_response(Step, Stream, Bytes, _Result) :-
    unexpected_bind_step(Step),
    wire_fail(Stream, unexpected_bind_response(Bytes)).

unexpected_bind_step(parse_complete).
unexpected_bind_step(command_complete).
unexpected_bind_step(data_row).
unexpected_bind_step(empty_query).
unexpected_bind_step(row_description).
unexpected_bind_step(ready_for_query).
unexpected_bind_step(unexpected(_)).

try_execute_response(Stream, BytesResponse, Result) :-
    response_step(BytesResponse, Step),
    execute_response(Step, Stream, BytesResponse, Result).

% Rows, or a bare CommandComplete for a statement that returned none:
% ext_get_data_rows/3 handles both and drains to ReadyForQuery.
execute_response(data_row, Stream, Bytes, Result) :-
    ext_get_data_rows(Stream, ColumnsData, Bytes),
    Result = data(ColumnsData).

execute_response(command_complete, Stream, Bytes, Result) :-
    ext_get_data_rows(Stream, ColumnsData, Bytes),
    Result = data(ColumnsData).

execute_response(empty_query, Stream, _Bytes, Result) :-
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_checked(Stream, BytesEnd),
    Result = [].

execute_response(error, Stream, Bytes, Result) :-
    error_message(Error, Bytes),
    sync_message(SyncBytes),
    put_bytes(Stream, SyncBytes),
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_checked(Stream, BytesEnd),
    Result = error(Error).

execute_response(Step, Stream, Bytes, _Result) :-
    unexpected_execute_step(Step),
    wire_fail(Stream, unexpected_execute_response(Bytes)).

unexpected_execute_step(parse_complete).
unexpected_execute_step(bind_complete).
unexpected_execute_step(row_description).
unexpected_execute_step(ready_for_query).
unexpected_execute_step(unexpected(_)).

%% row_step(+Bytes, -Step)
%
% What a message means inside the row-collection loop, decided from its
% type byte alone, before any I/O. The guards on the last clause make the
% five mutually exclusive, so the predicate is total and deterministic and
% no clause can undo another's work. That totality is the point: the caller
% has already taken these bytes off the socket and cannot put them back, so
% a loop that merely *fails* on an unforeseen message leaves the connection
% desynced and blames whichever message the caller happened to still hold.
row_step([68|_], row).                  % DataRow
row_step([67|_], done).                 % CommandComplete
row_step([78|_], skip).                 % NoticeResponse
row_step([69|_], error).                % ErrorResponse
row_step([B|_], unexpected(B)) :-
    B =\= 68,
    B =\= 67,
    B =\= 78,
    B =\= 69.

ext_get_data_rows(Stream, Columns, BytesData) :-
    row_step(BytesData, Step),
    ext_get_data_rows_(Step, Stream, Columns, BytesData).

% A NoticeResponse may arrive between rows. Skipping it is the whole fix:
% the loop used to know only DataRow and CommandComplete, so a notice
% desynced the wire.
ext_get_data_rows_(skip, Stream, Columns, _BytesData) :-
    get_sync_bytes(Stream, BytesData0),
    ext_get_data_rows(Stream, Columns, BytesData0).

ext_get_data_rows_(row, Stream, Columns, BytesData) :-
    data_row_outcome(BytesData, Outcome),
    ext_row_outcome(Outcome, Stream, Columns, BytesData).

ext_get_data_rows_(done, Stream, [], BytesData) :-
    command_complete_message(BytesData),
    sync_message(SyncBytes),
    put_bytes(Stream, SyncBytes),
    get_sync_bytes(Stream, BytesData0),
    ready_for_query_checked(Stream, BytesData0).

% A server-side error mid-rows is drained to ReadyForQuery so the
% connection stays usable, then surfaced labelled.
ext_get_data_rows_(error, Stream, _Columns, BytesData) :-
    error_message(Error, BytesData),
    sync_message(SyncBytes),
    put_bytes(Stream, SyncBytes),
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_checked(Stream, BytesEnd),
    throw(wire_row_error(Error)).

% Name the message that actually offended, not the one the caller held.
ext_get_data_rows_(unexpected(B), Stream, _Columns, BytesData) :-
    wire_fail(Stream, unexpected_row_message(B, BytesData)).

% data_row_outcome/2 is total over a DataRow, so its two outcomes are
% ordinary clauses here: no if-then-else, and no failure that could
% backtrack into a sibling of the caller once bytes have left the socket.
ext_row_outcome(columns(Column), Stream, [Column|Columns], _BytesData) :-
    get_sync_bytes(Stream, BytesData0),
    ext_get_data_rows(Stream, Columns, BytesData0).
ext_row_outcome(malformed, Stream, _Columns, BytesData) :-
    wire_fail(Stream, malformed_data_row(BytesData)).

%% wire_fail(+Stream, +Reason)
%
% Fail closed. A desynced connection is not reusable, and leaving it open
% is what turned a single protocol fault into thousands of put_byte/2
% existence_error(stream, _) lines: every later write went to a socket
% nobody had closed. Closing here means the next use reconnects instead.
wire_fail(Stream, Reason) :-
    catch(close(Stream), _, true),
    throw(wire_silent_failure(Reason)).


% https://www.postgresql.org/docs/current/protocol-flow.html#id-1.10.5.7.3

% Read one Postgres wire-protocol message. The dispatch on the
% first byte's value via continue_get_bytes/3 makes EOF a labelled
% throw rather than an int32/2 failure that silently kills the
% caller. Without this, get_byte/2's end_of_file atom flows into
% the int32 decoder, fails, and unwinds all the way to
% pg_query_or_throw's silent branch.
% get_byte/2 reports end of input as -1 on a binary stream, and
% socket_client_open/3 above opens this connection with type(binary) --
% the only kind of stream this library ever reads. The atom end_of_file
% is what a text stream yields, and is kept here so the test is total
% whichever a caller hands in.
end_of_input_t(Byte, Truth) :-
    memberd_t(Byte, [-1, end_of_file], Truth).

get_bytes(Stream, Bytes) :-
    get_byte(Stream, BType),
    if_(end_of_input_t(BType),
        throw(wire_silent_failure(stream_eof)),
        read_message(BType, Stream, Bytes)).

read_message(BType, Stream, Bytes) :-
    get_byte(Stream, B3),
    get_byte(Stream, B2),
    get_byte(Stream, B1),
    get_byte(Stream, B0),
    header_int32(Length, [B3, B2, B1, B0]),
    payload_length(Length, RemainingBytes),
    get_bytes(Stream, RemainingBytes, Bytes0),
    append([BType, B3, B2, B1, B0], Bytes0, Bytes).

% int32/2 decodes four bytes; a -1 among them is not a byte, and
% letting it reach the decoder turns a closed connection into a
% failure with nothing to catch.
header_int32(Length, Bytes) :-
    if_(any_end_of_input_t(Bytes),
        throw(wire_silent_failure(stream_eof)),
        int32(Length, Bytes)).

any_end_of_input_t([], false).
any_end_of_input_t([Byte|Bytes], Truth) :-
    if_(end_of_input_t(Byte),
        Truth = true,
        any_end_of_input_t(Bytes, Truth)).

% A declared length shorter than the four length bytes themselves
% cannot be honoured: Length - 4 would ask the payload loop for a
% negative count, which neither of its clauses accepts, and the read
% would fail rather than report the malformed header.
payload_length(Length, RemainingBytes) :-
    Length >= 4,
    RemainingBytes is Length - 4.
payload_length(Length, _RemainingBytes) :-
    Length < 4,
    throw(wire_silent_failure(declared_length_below_header(Length))).

get_bytes(_, 0, []).
get_bytes(Stream, RemainingBytes, Bytes) :-
    RemainingBytes > 0,
    get_byte(Stream, Byte),
    if_(end_of_input_t(Byte),
        throw(wire_silent_failure(stream_eof_in_payload(RemainingBytes))),
        continue_payload(Byte, Stream, RemainingBytes, Bytes)).

continue_payload(Byte, Stream, RemainingBytes, [Byte|Bytes]) :-
    RemainingBytes1 is RemainingBytes - 1,
    get_bytes(Stream, RemainingBytes1, Bytes).

put_bytes(_, []).
put_bytes(Stream, [Byte|Bytes]) :-
    put_byte(Stream, Byte),
    put_bytes(Stream, Bytes),
    !.

sql(Connection, Query, Result) :-
    sql_query(Query, TextQuery, Vars),
    keysort(Vars, SortedVars),
    maplist(pair_value, SortedVars, QueryVars),
    query(Connection, TextQuery, QueryVars, Result).

pair_value(_-B, B).
