% data_row_outcome/2 must be TOTAL over a DataRow message.
%
% The row loops used to guard their parse with an if-then-else:
%
%     (   data_row_message(Column, BytesData)
%     ->  ...
%     ;   wire_fail(Stream, malformed_data_row(BytesData))
%     )
%
% which was there because a message whose type byte says DataRow but whose
% body will not parse has to be REPORTED: a bare failure would fail the
% loop, and the caller would backtrack into its sibling clauses after bytes
% had already left the socket -- the original desync defect.
%
% Making the parse total removes the need for the guard: every DataRow,
% well-formed or not, yields exactly one outcome, and the loop dispatches
% on it with ordinary clause selection.
%
% Run with:
%   scryer-prolog tests/data_row_outcome_regression.pl

:- use_module(library(format)).
:- use_module(library(lists)).
:- use_module(library(charsio)).
:- use_module('../messages').

expect(Label, Bytes, Expected) :-
    findall(O, data_row_outcome(Bytes, O), Os),
    (   Os == [Expected]
    ->  format("  ok    ~w -> ~q~n", [Label, Expected])
    ;   format("  FAIL  ~w -> ~q, expected exactly [~q]~n", [Label, Os, Expected])
    ).

main :-
    format("data_row_outcome/2: total over a DataRow~n", []),
    % The row the nightly import choked on: one field, length 1, value "1".
    expect('the logged row', [68,0,0,0,11,0,1,0,0,0,1,49], columns([['1']])),
    % A real roster row: one field of 32 bytes.
    Did = "did:plc:dljxd7ehu2nedcgidnkbzywc",
    chars_utf8bytes(Did, DidBytes),
    append([68,0,0,0,42,0,1,0,0,0,32], DidBytes, DidRow),
    expect('32-byte did', DidRow, columns([Did])),
    % Two fields.
    expect('two fields', [68,0,0,0,20,0,2,0,0,0,1,97,0,0,0,1,98],
           columns([[a],[b]])),
    % A NULL column: length -1.
    expect('null column', [68,0,0,0,11,0,1,255,255,255,255], columns([null])),
    % Truncated: header says one field, no length prefix follows.
    expect('no length prefix', [68,0,0,0,6,0,1], malformed),
    % Truncated: length prefix cut short.
    expect('short length prefix', [68,0,0,0,8,0,1,0,0], malformed),
    % Length claims more bytes than the message holds.
    expect('length past the end', [68,0,0,0,11,0,1,0,0,0,99,49], malformed),
    % Header itself truncated.
    expect('truncated header', [68,0,0], malformed),
    halt.
:- initialization(main).
