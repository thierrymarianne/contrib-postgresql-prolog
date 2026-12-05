% Regression: a NoticeResponse arriving between DataRows desynced the wire.
%
% ext_get_data_rows/3 knew two messages, DataRow and CommandComplete. Anything
% else -- a NoticeResponse, an ErrorResponse -- matched neither clause, so the
% predicate FAILED after it had already consumed bytes from the socket. The
% caller, try_execute_response/3, had no cut on its DataRow clause, so that
% failure backtracked into the sibling clauses, which read further from a
% stream now out of step, and the catch-all threw
%
%     wire_silent_failure(unexpected_execute_response(BytesResponse))
%
% naming BytesResponse -- the FIRST message, a perfectly valid DataRow. The
% log therefore blamed a healthy row for a notice it never mentioned. The
% connection was then unusable, and every later put_bytes/2 on it raised
% existence_error(stream, _) from put_byte/2: 12,719 such lines over 268 dead
% connections in one weaving-the-web import log.
%
% The cure is to decide what a message means with a pure predicate, before any
% I/O, so the row loop can skip a notice, surface an error, and name the
% message that actually offended. row_step/2 is that predicate: total over the
% first byte, no cut, no stream, no side effect -- which is what makes it
% testable here without a server.
%
% Run with:
%   scryer-prolog tests/execute_response_regression.pl

:- use_module(library(format)).
:- use_module(library(lists)).
:- use_module('../postgresql').

% The DataRow the nightly import actually choked on: 'D', one field, value "1".
logged_data_row([68,0,0,0,11,0,1,0,0,0,1,49]).

notice_response([78,0,0,0,5,0]).            % 'N'
error_response([69,0,0,0,6,0,0]).           % 'E'
command_complete([67,0,0,0,13,83,69,76,69,67,84,32,49,0]).  % 'C' "SELECT 1"
row_description([84,0,0,0,6,0,0]).          % 'T' -- not expected mid-rows

expect(Name, Bytes, Expected) :-
    (   catch(postgresql:row_step(Bytes, Got), E, (Got = threw(E), true))
    ->  true
    ;   Got = failed
    ),
    (   Got == Expected
    ->  format("  ok    ~w -> ~q~n", [Name, Got])
    ;   format("  FAIL  ~w -> ~q, expected ~q~n", [Name, Got, Expected])
    ).

main :-
    format("row_step/2: what a message means inside the row loop~n", []),
    logged_data_row(D),   expect('DataRow (the logged one)', D, row),
    command_complete(C),  expect('CommandComplete', C, done),
    notice_response(N),   expect('NoticeResponse  <-- the bug', N, skip),
    error_response(E),    expect('ErrorResponse', E, error),
    row_description(T),   expect('RowDescription (unexpected)', T, unexpected(84)),
    format("~ndeterminism: row_step/2 must leave no choicepoint~n", []),
    logged_data_row(D2),
    findall(K, postgresql:row_step(D2, K), Ks),
    (   Ks == [row]
    ->  format("  ok    one solution: ~q~n", [Ks])
    ;   format("  FAIL  solutions ~q, expected [row]~n", [Ks])
    ),
    halt.
:- initialization(main).
