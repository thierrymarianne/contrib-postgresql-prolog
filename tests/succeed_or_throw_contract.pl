%% The contract query/3 and query/4 owe their callers.
%
% Two properties, each of which has been broken in production once:
%
%   1. DETERMINISM. A finished exchange leaves no choicepoint. A caller's
%      later failure must not back into the driver and provoke a second
%      reading of bytes already consumed. When it did, a valid DataRow was
%      reported as unexpected_execute_response([68,...]), a healthy
%      connection was closed, and every later query on it raised
%      existence_error(stream, _) from put_byte/2.
%
%   2. SUCCEED OR THROW, NEVER FAIL. The caller's recovery is a bare
%      catch/3 with no failure fallback (see pg_query_or_throw/4 in the
%      consumer), so a silent failure gives it nothing to react to and
%      propagates until something unrelated aborts -- in the import, as
%      get_list_request_failed/1, several predicates away.
%
% The two pull in opposite directions: 1 wants fewer clauses to retry, 2
% wants no path that merely fails. Only a total, deterministic classifier
% (response_step/2) satisfies both, which is why this test guards them
% together. Anything that reintroduces a cut-free fallback clause, or
% turns a throw back into a failure, fails here.
:- use_module('../postgresql').
:- use_module(library(lists)).
:- use_module(library(os)).
:- use_module(library(format)).

report(Name, ok)        :- format("  ok     ~w~n", [Name]).
report(Name, fail(Why)) :- format("  FAIL   ~w: ~w~n", [Name, Why]).

% connect/6 takes User, Password, Host, Port, Database -- in that order.
% Passing them in any other order feeds the password to
% socket_client_open/3, which names it in its error message.
env_connection(Connection) :-
    getenv("DATABASE_USERNAME", User),
    getenv("DATABASE_PASSWORD", Password),
    getenv("DATABASE_HOST", Host),
    getenv("DATABASE_PORT", PortChars),
    getenv("DATABASE_DB_NAME", Database),
    number_chars(Port, PortChars),
    postgresql:connect(User, Password, Host, Port, Database, Connection).

%% Exactly one solution, and no throw on re-entry: the determinism property.
solutions_of_query(Connection, SQL, Params, Count) :-
    findall(R, postgresql:query(Connection, SQL, Params, R), Rs),
    length(Rs, Count).

deterministic(Connection, SQL, Params, Outcome) :-
    catch(solutions_of_query(Connection, SQL, Params, Count),
          E,
          Count = threw(E)),
    determinism_outcome(Count, Outcome).

determinism_outcome(1, ok).
determinism_outcome(0, fail('no solution -- the driver FAILED')).
determinism_outcome(threw(E), fail(threw(E))).
determinism_outcome(N, fail(extra_solutions(N))) :-
    integer(N), N > 1.

%% A caller's later goal fails. The driver must not throw, and the
%% connection must stay usable: the exact shape of the production fault.
survives_caller_failure(Connection, Outcome) :-
    catch(caller_fails_then_queries(Connection), E, Outcome = fail(threw(E))),
    survived(Outcome).
survived(ok).
survived(fail(X)) :- nonvar(X).

caller_fails_then_queries(Connection) :-
    mismatch_attempt(Connection),
    postgresql:query(Connection, "SELECT 2::text;", [], Again),
    still_usable(Again).

% The caller asks for a shape the row cannot have, so its goal fails.
mismatch_attempt(Connection) :-
    postgresql:query(Connection, "SELECT 1::text;", [], data([[['9']]])).
mismatch_attempt(_Connection).

still_usable(data([[['2']]])).

%% Never fail: a statement the server rejects must THROW, not fail.
rejected_throws(Connection, Outcome) :-
    catch(reject_attempt(Connection), _E, Outcome = ok),
    rejected(Outcome).
rejected(ok).
rejected(fail('returned instead of throwing')).
rejected(fail('FAILED instead of throwing')).

reject_attempt(Connection) :-
    postgresql:query(Connection, "SELECT * FROM a_table_that_does_not_exist;", [], R),
    reject_result(R).
reject_result(error(_)).
reject_result(_) :- throw(reported).

%% A table of this session's own, so the test needs no particular
%% database: it runs against CI's throwaway Postgres and against a
%% developer's alike. TEMP, so it leaves nothing behind.
fixture(Connection) :-
    postgresql:query(Connection,
        "CREATE TEMP TABLE contract_fixture (screen_name text);", ok),
    postgresql:query(Connection,
        "INSERT INTO contract_fixture VALUES ('did:plc:6sjvlpkzvlxd72k2arsv22yd'), ('b'), ('c'), ('d');", ok).

main :-
    format("the contract query/4 owes its callers~n", []),
    env_connection(C),

    deterministic(C, "SELECT 1::text;", [], O1),
    report('exactly one solution, rows returned   <-- determinism', O1),

    deterministic(C, "SELECT $1::text;", ["x"], O2),
    report('exactly one solution, bound parameter', O2),

    fixture(C),
    deterministic(C, "SELECT count(*)::text FROM contract_fixture WHERE screen_name = $1;",
                  ["did:plc:6sjvlpkzvlxd72k2arsv22yd"], O3),
    report('exactly one solution, the import query', O3),

    deterministic(C, "SELECT screen_name FROM contract_fixture LIMIT 3;", [], O4),
    report('exactly one solution, several rows', O4),

    survives_caller_failure(C, O5),
    report('a caller failure neither throws nor kills the connection', O5),

    rejected_throws(C, O6),
    report('a rejected statement throws, never fails   <-- the contract', O6),

    deterministic(C, "SELECT 3::text;", [], O7),
    report('still usable after all of it', O7).

:- initialization(main).
