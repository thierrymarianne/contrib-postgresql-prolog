% Regression: RowDescription failed to parse for any real table column.
%
% get_row_fields/3 split the field name off at its NUL terminator:
%
%     split(Bytes, 0, StringBytes, R),   % StringBytes excludes the NUL
%     pstring(Column, StringBytes),      % ...and pstring demands one
%
% but pstring/2 in decode mode is `append(ByteString, [0], Bytes)` -- it
% requires its input to END with a zero, because elsewhere it is handed a
% NUL-terminated string. split/4 had already removed that zero, so the
% correct split was rejected and split/4, being `append/3`, backtracked to
% the NEXT zero byte in the message.
%
% For a computed column -- count(*), a literal, a cast -- the fixed fields
% that follow the name are table OID 0 and attnum 0, so a later split lands
% on a clean boundary and the name comes out right BY LUCK. For a direct
% reference to a table column the table OID is non-zero, no split satisfies
% both predicates, and the parse fails -- silently, because
% try_query_response/3 has no catch-all: query/3 just fails.
%
% Both byte vectors below were captured off the wire from caprica against
% publishers_list, for `SELECT screen_name::text` and `SELECT screen_name`.
%
% Run with:
%   scryer-prolog tests/row_description_regression.pl

:- use_module(library(format)).
:- use_module(library(lists)).
:- use_module('../messages').

% SELECT screen_name::text -- table OID 0, attnum 0, type 25 (text).
expression_column(
  [84,0,0,0,36,0,1,115,99,114,101,101,110,95,110,97,109,101,0,
   0,0,0,0, 0,0, 0,0,0,25, 255,255, 255,255,255,255, 0,0]).

% SELECT screen_name -- table OID 28162460, attnum 3, type 1043 (varchar).
table_column(
  [84,0,0,0,36,0,1,115,99,114,101,101,110,95,110,97,109,101,0,
   1,173,185,156, 0,3, 0,0,4,19, 255,255, 0,0,1,3, 0,0]).

% Two columns: name, screen_name -- proves the per-field stride is right.
two_table_columns(
  [84,0,0,0,64,0,2,
   110,97,109,101,0,                                  % "name"
   1,173,185,156, 0,2, 0,0,4,19, 255,255, 0,0,1,3, 0,0,
   115,99,114,101,101,110,95,110,97,109,101,0,        % "screen_name"
   1,173,185,156, 0,3, 0,0,4,19, 255,255, 0,0,1,3, 0,0]).

expect(Label, Bytes, Expected) :-
    (   row_description_message(Got, Bytes)
    ->  true
    ;   Got = failed
    ),
    (   Got == Expected
    ->  format("  ok    ~w -> ~q~n", [Label, Got])
    ;   format("  FAIL  ~w -> ~q,~n              expected ~q~n", [Label, Got, Expected])
    ).

main :-
    format("row_description_message/2~n", []),
    expression_column(E),
    expect('expression column (worked by luck)', E, [[s,c,r,e,e,n,'_',n,a,m,e]]),
    table_column(T),
    expect('real table column  <-- the bug', T, [[s,c,r,e,e,n,'_',n,a,m,e]]),
    two_table_columns(W),
    expect('two table columns (field stride)', W,
           [[n,a,m,e], [s,c,r,e,e,n,'_',n,a,m,e]]),
    format("~ndeterminism: one solution only~n", []),
    findall(C, row_description_message(C, T), Cs),
    length(Cs, N),
    (   N =:= 1
    ->  format("  ok    ~w solution~n", [N])
    ;   format("  FAIL  ~w solutions: ~q~n", [N, Cs])
    ),
    halt.
:- initialization(main).
