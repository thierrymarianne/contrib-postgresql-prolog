:- module(query_redo_determinism_test, [run_test/0]).

:- use_module(library(format)).
:- use_module(library(lists)).
:- use_module(library(os)).

:- use_module('../postgresql', [connect/6, query/4]).

/*
Regression: a query/4 call that already succeeded must not throw
when its caller backtracks into it.

try_execute_response/3 dispatches on the first message of the
Execute response. Its four later clauses each commit with a cut,
but the first one -- the data-row clause, the one every
row-returning query goes through -- does not:

    try_execute_response(Stream, BytesResponse, Result) :-
        ext_get_data_rows(Stream, ColumnsData, BytesResponse),
        Result = data(ColumnsData).

ext_get_data_rows/3 has already consumed DataRow .. CommandComplete
.. ReadyForQuery by the time that clause succeeds, so the solution
is the only one there is. Without a cut the clause stays
re-executable. On a redo, ext_get_data_rows/3 cannot produce a
second solution, so Prolog walks on to the remaining clauses. The
response bytes are a DataRow, so empty_query_message/1,
error_message/2 and notice_message/1 all fail, and control reaches
the catch-all:

    try_execute_response(_Stream, BytesResponse, _Result) :-
        throw(wire_silent_failure(unexpected_execute_response(BytesResponse))).

The result is a wire-desync exception raised over a response that
was parsed perfectly, naming the first DataRow of the query that
had just returned it. Callers that treat wire_silent_failure/1 as
"the connection is broken" then tear down a healthy connection and
retry; because the retry is reached through the same choice point,
it raises the same exception again.

Any caller can trigger this: it takes nothing more than a failure
after the query, anywhere in the continuation.
*/

env_or_default(Name, Default, Value) :-
    (   getenv(Name, V)
    ->  Value = V
    ;   Value = Default ).

open_connection(Conn) :-
    env_or_default("DATABASE_HOST",     "127.0.0.1", Host),
    env_or_default("DATABASE_PORT",     "5433",      PortChars),
    number_chars(Port, PortChars),
    env_or_default("DATABASE_USERNAME", "postgres",  User),
    env_or_default("DATABASE_PASSWORD", "postgres",  Pass),
    env_or_default("DATABASE_DB_NAME",  "postgres",  DB),
    format("[..] connecting to ~s:~d as ~s -> ~s~n", [Host, Port, User, DB]),
    connect(User, Pass, Host, Port, DB, Conn).

%% expect_first_solution(+Conn, +SQL, +Params, +Expected)
%
% The query answers as documented on its first solution.
expect_first_solution(Conn, SQL, Params, Expected) :-
    (   query(Conn, SQL, Params, Result)
    ->  (   Result == Expected
        ->  format("[OK] ~s answered ~q~n", [SQL, Result])
        ;   format("[KO] ~s answered ~q, expected ~q~n", [SQL, Result, Expected]),
            halt(1)
        )
    ;   format("[KO] ~s failed outright~n", [SQL]),
        halt(1)
    ).

%% expect_redo_fails_quietly(+Conn, +SQL, +Params)
%
% Backtracking into that same call exhausts it without raising.
expect_redo_fails_quietly(Conn, SQL, Params) :-
    catch(
        (   (   query(Conn, SQL, Params, _),
                fail
            ;   format("[OK] redo of ~s failed quietly~n", [SQL])
            )
        ),
        E,
        (   format("[KO] redo of ~s threw ~q~n", [SQL, E]),
            halt(1)
        )
    ).

%% expect_usable(+Conn)
%
% The connection is still in sync afterwards: the redo must not
% have read or written anything on the wire.
expect_usable(Conn) :-
    catch(
        (   query(Conn, "SELECT $1::text", ["still-usable"], R)
        ->  (   R == data([["still-usable"]])
            ->  format("[OK] connection still usable after the redo~n", [])
            ;   format("[KO] connection out of sync, answered ~q~n", [R]),
                halt(1)
            )
        ;   format("[KO] connection unusable after the redo~n", []),
            halt(1)
        ),
        E,
        (   format("[KO] connection unusable after the redo: ~q~n", [E]),
            halt(1)
        )
    ).

run_test :-
    open_connection(Conn),

    % A row-returning statement: ext_get_data_rows/3 walks DataRow
    % then CommandComplete.
    expect_first_solution(Conn, "SELECT $1::text", ["1"], data([["1"]])),
    expect_redo_fails_quietly(Conn, "SELECT $1::text", ["1"]),

    % A statement with no rows: ext_get_data_rows/3 meets
    % CommandComplete straight away. Same clause, same redo.
    expect_first_solution(Conn, "SELECT $1::text WHERE false", ["1"], data([])),
    expect_redo_fails_quietly(Conn, "SELECT $1::text WHERE false", ["1"]),

    expect_usable(Conn),

    format("[OK] query/4 is deterministic on redo~n", []),
    halt(0).
