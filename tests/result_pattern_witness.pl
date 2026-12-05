% Witness: the caller's Result pattern drove the parse, and a mismatch
% was reported as a wire fault that destroyed a healthy connection.
%
% try_execute_response/3's first clause was
%
%     try_execute_response(Stream, BytesResponse, Result) :-
%         ext_get_data_rows(Stream, ColumnsData, BytesResponse),
%         Result = data(ColumnsData).
%
% with Result supplied by the caller. A caller passing a bound pattern --
% data([[Zero]]) for a count it expects to be zero, say -- constrains the
% parse. When the real answer differs, that unification fails, the clause
% fails, and control reaches the catch-all, which throws
%
%     wire_silent_failure(unexpected_execute_response(BytesResponse))
%
% naming a DataRow that was perfectly valid. Since the catch-all also
% closes the stream (correctly, for a real desync), every later query on
% that connection then raised existence_error(stream, _) from put_byte/2.
%
% Nothing was wrong with the wire. Tracing the exchange shows
% 49 50 68 67 90 -- ParseComplete, BindComplete, DataRow, CommandComplete,
% ReadyForQuery -- a complete, fully drained response.
%
% This is the fault behind the weaving-the-web import: one member whose
% event count was 1 instead of 0, then 21 members failing on the connection
% it had taken down. 268 such connections in one log, 12,719 error lines.
%
% The cure is that a caller's pattern must not drive the parse: the rows
% are read into a fresh variable and unified with Result afterwards, so a
% mismatch is an ordinary failure of query/3 or query/4 and the connection
% stays usable.
%
% Needs a live database; reads only.
%   DATABASE_USERNAME=... DATABASE_PASSWORD=... DATABASE_HOST=... \
%   DATABASE_PORT=... DATABASE_DB_NAME=... \
%   scryer-prolog tests/result_pattern_witness.pl

:- use_module(library(format)).
:- use_module(library(lists)).
:- use_module(library(os)).
:- use_module('../postgresql').

conn(C) :-
    getenv("DATABASE_USERNAME", U), getenv("DATABASE_PASSWORD", P),
    getenv("DATABASE_HOST", H), getenv("DATABASE_DB_NAME", D),
    getenv("DATABASE_PORT", PC), number_chars(Port, PC),
    postgresql:connect(U, P, H, Port, D, C).

% Returns exactly one row, one column, the text "1".
one("SELECT count(*)::text how_many FROM (SELECT 1) t WHERE $1 = $1;").

outcome4(C, Sql, Params, Pattern, R) :-
    (   catch(postgresql:query(C, Sql, Params, Pattern), E, (R = threw(E), true))
    ->  (   var(R) -> R = matched ; true )
    ;   R = failed
    ).

report(Label, Got, Expected) :-
    (   Got == Expected
    ->  format("  ok    ~w -> ~q~n", [Label, Got])
    ;   format("  FAIL  ~w -> ~q, expected ~q~n", [Label, Got, Expected])
    ).

main :-
    format("a caller's Result pattern must not drive the parse~n", []),
    one(S),
    conn(C1), outcome4(C1, S, ["x"], _, R1),
    report('unbound Result still returns the rows', R1, matched),

    conn(C2), outcome4(C2, S, ["x"], data([[_]]), R2),
    report('a matching pattern still matches', R2, matched),

    % Was: threw wire_silent_failure(unexpected_execute_response([68,...])).
    conn(C3), outcome4(C3, S, ["x"], data([['0']]), R3),
    report('a mismatched value FAILS, not throws  <-- the witness', R3, failed),

    conn(C4), outcome4(C4, S, ["x"], data([[_,_]]), R4),
    report('a wrong column count fails', R4, failed),

    conn(C5), outcome4(C5, S, ["x"], ok, R5),
    report('a wrong result shape fails', R5, failed),

    % The cascade: after a mismatch the SAME connection must still work.
    conn(C6),
    outcome4(C6, S, ["x"], data([['0']]), _),
    outcome4(C6, S, ["x"], _, R6),
    report('the connection survives a mismatch  <-- the cascade', R6, matched),

    outcome4(C6, S, ["x"], data([['0']]), _),
    outcome4(C6, S, ["x"], data([['0']]), _),
    outcome4(C6, S, ["x"], _, R7),
    report('and survives several', R7, matched),
    halt.
:- initialization(main).
