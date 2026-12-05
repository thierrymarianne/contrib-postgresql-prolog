:- module(postgresql, [connect/6, query/3, query/4, sql/3, row_step/2, message_sync_step/2]).

:- use_module(library(lists)).
:- use_module(library(charsio)).
:- use_module(library(sockets)).
:- use_module(library(reif)).
:- use_module(library(dif)).


:- use_module(messages).
% scram.pl pulls in library(crypto), whose eager load makes the Logtalk
% test suite hang under Scryer 0.9.4 + Logtalk 3.70.0 (the pair this repo
% pins for that job, since Scryer >= 0.10 dropped the Logtalk adapter).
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


query(postgresql(Stream), Query, Result) :-
    query_message(Query, BytesQuery),
    put_bytes(Stream, BytesQuery),
    get_sync_bytes(Stream, BytesResponse),
    try_query_response(Stream, BytesResponse, Result).

% after a query message, the following messages can be received
% - CommandComplete
% - RowDescription -> N DataRow
% - EmptyQueryResponse
% - ErrorResponse
% - NoticeResponse
% and then a ReadyForQuery message
try_query_response(Stream, BytesResponse, Result) :-
    command_complete_message(BytesResponse),!,
    Result = ok,
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_message(BytesEnd).

try_query_response(Stream, BytesResponse, Result) :-
    row_description_message(ColumnsDescription, BytesResponse),!,
    % then zero or more data rows
    get_sync_bytes(Stream, BytesData),
    get_data_rows(Stream, ColumnsData, BytesData),
    Result = data(ColumnsDescription, ColumnsData).
    % until we get a command complete message

try_query_response(Stream, BytesResponse, Result) :-
    empty_query_message(BytesResponse),!,
    Result = [],
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_message(BytesEnd).

try_query_response(Stream, BytesResponse, Result) :-
    error_message(Error, BytesResponse),!,
    Result = error(Error),
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_message(BytesEnd).

try_query_response(Stream, BytesResponse, Result) :-
    notice_message(BytesResponse),!,
    get_sync_bytes(Stream, BytesResponse0),
    try_query_response(Stream, BytesResponse0, Result).

% Previously absent: anything unforeseen here made query/3 FAIL rather
% than report, so a malformed RowDescription looked like an empty result
% to every caller. Fail closed and name the message instead.
try_query_response(Stream, BytesResponse, _Result) :-
    wire_fail(Stream, unexpected_query_response(BytesResponse)).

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
    ready_for_query_message(BytesData0).

get_data_rows_(error, Stream, _Columns, BytesData) :-
    error_message(Error, BytesData),
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_message(BytesEnd),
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
query(postgresql(Stream), Query, Params, Result) :-
    length(Params, NumberParams),
    parse_message(Query, NumberParams, QueryBytes),
    put_bytes(Stream, QueryBytes),
    flush_message(FlushBytes),
    put_bytes(Stream, FlushBytes),
    get_sync_bytes(Stream, ResponseBytes),
    try_parse_response(Stream, ResponseBytes, Params, Result).

try_parse_response(Stream, BytesData, Params, Result) :-
    parse_complete_message(BytesData),!,
    bind_message(Params, BindBytes),
    put_bytes(Stream, BindBytes),
    flush_message(FlushBytes),
    put_bytes(Stream, FlushBytes),
    get_sync_bytes(Stream, ResponseBytes),
    try_bind_response(Stream, ResponseBytes, Result).

try_parse_response(Stream, BytesResponse, _, Result) :-
    error_message(Error, BytesResponse),!,
    Result = error(Error),
    sync_message(SyncBytes),
    put_bytes(Stream, SyncBytes),
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_message(BytesEnd).

% Skip transient NoticeResponse so it doesn't desync at the Parse step.
try_parse_response(Stream, BytesResponse, Params, Result) :-
    notice_message(BytesResponse),!,
    get_sync_bytes(Stream, BytesResponse0),
    try_parse_response(Stream, BytesResponse0, Params, Result).

% Surface anything else so the upstream caller doesn't silently fail.
try_parse_response(Stream, BytesResponse, _, _) :-
    wire_fail(Stream, unexpected_parse_response(BytesResponse)).

try_bind_response(Stream, BytesData, Result) :-
    bind_complete_message(BytesData),!,
    execute_message(ExecuteBytes),
    put_bytes(Stream, ExecuteBytes),
    flush_message(FlushBytes),
    put_bytes(Stream, FlushBytes),
    get_sync_bytes(Stream, ResponseBytes),
    try_execute_response(Stream, ResponseBytes, Result).

% Was previously declared at arity 4 -- unreachable from the arity-3
% call site at try_parse_response/4, which made every server-side
% error at the BIND step a silent failure of try_bind_response/3.
% Surfacing the error here is what lets the count(*) dedup probe stop
% being routed through pg_query_silently_failed/2 + record_skipped_post/3
% and instead carry the labelled pg_error/1 the caller already handles.
try_bind_response(Stream, BytesResponse, Result) :-
    error_message(Error, BytesResponse),!,
    Result = error(Error),
    sync_message(SyncBytes),
    put_bytes(Stream, SyncBytes),
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_message(BytesEnd).

% Skip transient NoticeResponse messages between Bind and BindComplete
% so an informational notice doesn't desync the protocol.
try_bind_response(Stream, BytesResponse, Result) :-
    notice_message(BytesResponse),!,
    get_sync_bytes(Stream, BytesResponse0),
    try_bind_response(Stream, BytesResponse0, Result).

% Anything else at this step is an unexpected message shape -- surface
% it rather than fail silently so the upstream caller (pg_query_or_throw)
% records it via record_pg_query_failure/3 with reason(thrown(...)).
try_bind_response(Stream, BytesResponse, _Result) :-
    wire_fail(Stream, unexpected_bind_response(BytesResponse)).

try_execute_response(Stream, BytesResponse, Result) :-
    ext_get_data_rows(Stream, ColumnsData, BytesResponse),
    Result = data(ColumnsData).

try_execute_response(Stream, BytesResponse, Result) :-
    empty_query_message(BytesResponse),!,
    Result = [],
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_message(BytesEnd).

try_execute_response(Stream, BytesResponse, Result) :-
    error_message(Error, BytesResponse),!,
    Result = error(Error),
    sync_message(SyncBytes),
    put_bytes(Stream, SyncBytes),
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_message(BytesEnd).

% Skip transient NoticeResponse so it doesn't desync at the Execute step.
try_execute_response(Stream, BytesResponse, Result) :-
    notice_message(BytesResponse),!,
    get_sync_bytes(Stream, BytesResponse0),
    try_execute_response(Stream, BytesResponse0, Result).

% Catch-all so anything else surfaces as a labelled throw rather than
% making the whole query/4 chain fail silently and route through
% pg_query_silently_failed/2 + record_skipped_post/3.
try_execute_response(Stream, BytesResponse, _Result) :-
    wire_fail(Stream, unexpected_execute_response(BytesResponse)).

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
    ready_for_query_message(BytesData0).

% A server-side error mid-rows is drained to ReadyForQuery so the
% connection stays usable, then surfaced labelled.
ext_get_data_rows_(error, Stream, _Columns, BytesData) :-
    error_message(Error, BytesData),
    sync_message(SyncBytes),
    put_bytes(Stream, SyncBytes),
    get_sync_bytes(Stream, BytesEnd),
    ready_for_query_message(BytesEnd),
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
get_bytes(Stream, Bytes) :-
    get_byte(Stream, BType),
    continue_get_bytes(BType, Stream, Bytes).

continue_get_bytes(end_of_file, _Stream, _Bytes) :-
    throw(wire_silent_failure(stream_eof)).
continue_get_bytes(BType, Stream, Bytes) :-
    dif(BType, end_of_file),
    get_byte(Stream, B3),
    get_byte(Stream, B2),
    get_byte(Stream, B1),
    get_byte(Stream, B0),
    int32(Length, [B3, B2, B1, B0]),
    RemainingBytes is Length - 4,
    get_bytes(Stream, RemainingBytes, Bytes0),
    append([BType, B3, B2, B1, B0], Bytes0, Bytes).

get_bytes(_, 0, []).
get_bytes(Stream, RemainingBytes, [B|Bytes]) :-
    RemainingBytes > 0,
    get_byte(Stream, B),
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
