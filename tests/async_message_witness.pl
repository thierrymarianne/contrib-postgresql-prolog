% Witness: an asynchronous message desynced the connection for good.
%
% PostgreSQL may send ParameterStatus ('S'), NoticeResponse ('N') and
% NotificationResponse ('A') at ANY point in a session, not only where a
% response is expected -- see the "Asynchronous Operations" section of the
% protocol. A client must accept and ignore them wherever they appear.
%
% This library did not. Any message its dispatchers did not recognise left
% the REST of that response sitting in the socket, so the next query read a
% stale message and failed on it. Running
%
%     SET application_name = 'probe'
%
% is enough: application_name is a reportable GUC, so the server answers
% with ParameterStatus, CommandComplete, ReadyForQuery. try_query_response/3
% handled none of those first, abandoned the exchange, and the next
% extended query read the stale ReadyForQuery and threw
%
%     wire_silent_failure(unexpected_parse_response([90,0,0,0,5,73]))
%
% 90 = 'Z', status 'I'. synchronous_commit, by contrast, is NOT reportable,
% which is why only some SETs broke the connection and the fault looked
% intermittent.
%
% This is the defect behind the weaving-the-web import log: 268 dead
% connections, each followed by a burst of put_byte/2 errors.
%
% Needs a live database; reads only, apart from two session-local SETs.
%   DATABASE_USERNAME=... DATABASE_PASSWORD=... DATABASE_HOST=... \
%   DATABASE_PORT=... DATABASE_DB_NAME=... \
%   scryer-prolog tests/async_message_witness.pl

:- use_module(library(format)).
:- use_module(library(lists)).
:- use_module(library(os)).
:- use_module('../postgresql').

conn(C) :-
    getenv("DATABASE_USERNAME", U), getenv("DATABASE_PASSWORD", P),
    getenv("DATABASE_HOST", H), getenv("DATABASE_DB_NAME", D),
    getenv("DATABASE_PORT", PC), number_chars(Port, PC),
    postgresql:connect(U, P, H, Port, D, C).

probe_extended(C, Sql, R) :-
    (   catch(postgresql:query(C, Sql, [], R0), E, (R0 = threw(E), true))
    ->  R = R0
    ;   R = failed
    ).

probe_simple(C, Sql, R) :-
    (   catch(postgresql:query(C, Sql, R0), E, (R0 = threw(E), true))
    ->  R = R0
    ;   R = failed
    ).

check(Label, R) :-
    (   (R = data(_) ; R = data(_,_) ; R == ok)
    ->  format("  ok     ~w~n", [Label])
    ;   format("  FAIL   ~w -> ~q~n", [Label, R])
    ).

main :-
    format("asynchronous ParameterStatus must not desync the session~n", []),
    conn(C),
    probe_extended(C, "SELECT 1", R1),
    check('extended query, fresh connection', R1),

    % Not reportable: no ParameterStatus, so this always worked.
    probe_simple(C, "SET synchronous_commit = off", R2),
    check('SET synchronous_commit (not reportable)', R2),

    % Reportable: the server answers with ParameterStatus first.
    probe_simple(C, "SET application_name = 'witness'", R3),
    check('SET application_name (reportable)  <-- the witness', R3),

    % The real damage: the NEXT query used to read the stale ReadyForQuery.
    probe_extended(C, "SELECT 1", R4),
    check('extended query after it (was: stale ReadyForQuery)', R4),

    probe_simple(C, "SELECT relname FROM pg_class LIMIT 3", R5),
    check('simple query after it', R5),

    probe_simple(C, "SET application_name = 'witness2'", R6),
    check('a second reportable SET', R6),

    probe_extended(C, "SELECT 1", R7),
    check('extended query after that', R7),
    halt.
:- initialization(main).
