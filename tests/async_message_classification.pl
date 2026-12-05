% message_sync_step/2 decides which messages the server may interject.
%
% The companion to tests/async_message_witness.pl, which needs a live
% database: this one is pure and runs anywhere. ParameterStatus,
% NoticeResponse and NotificationResponse are asynchronous and must be
% skipped wherever they appear; every other message belongs to the
% response being read.
%
% Run with:
%   scryer-prolog tests/async_message_classification.pl

:- use_module(library(format)).
:- use_module(library(lists)).
:- use_module('../postgresql').

expect(Label, Type, Expected) :-
    findall(S, postgresql:message_sync_step([Type,0,0,0,5], S), Steps),
    (   Steps == [Expected]
    ->  format("  ok    ~w (~w) -> ~q~n", [Label, Type, Expected])
    ;   format("  FAIL  ~w (~w) -> ~q, expected exactly [~q]~n", [Label, Type, Steps, Expected])
    ).

main :-
    format("message_sync_step/2~n", []),
    expect('ParameterStatus',      83, async),
    expect('NoticeResponse',       78, async),
    expect('NotificationResponse', 65, async),
    expect('ReadyForQuery',        90, sync),
    expect('DataRow',              68, sync),
    expect('CommandComplete',      67, sync),
    expect('ErrorResponse',        69, sync),
    expect('RowDescription',       84, sync),
    expect('ParseComplete',        49, sync),
    expect('BindComplete',         50, sync),
    expect('EmptyQueryResponse',   73, sync),
    expect('Authentication',        82, sync),
    halt.
:- initialization(main).
