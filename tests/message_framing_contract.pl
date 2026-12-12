%% What get_bytes/2 owes its caller when the connection does not hold.
%
% get_bytes/2 reads one wire-protocol message: a type byte, a four-byte
% declared length, then length-4 payload bytes. Its first clause already
% means to treat a closed connection as an event worth naming, and the
% comment above it says why -- without that, get_byte/2's end-of-input
% value reaches the int32 decoder, fails there, and unwinds as a silent
% failure several predicates away from the cause.
%
% That guard could not fire. It dispatched on the atom end_of_file,
% which is what a *text* stream yields; connect/6 opens the connection
% with type(binary), and on a binary stream get_byte/2 reports end of
% input as -1. Every closed-connection path therefore reached the
% caller as one of the two things the guard exists to prevent:
%
%     closed before anything      failed silently
%     closed after the type byte  failed silently
%     closed mid-payload          read back [82,0,0,0,8,1,2,-1,-1]
%     declared length below 4     failed silently
%
% The third is the worst of them: -1 is not a byte, and a message
% carrying two of them decodes around values that were never sent.
%
% A declared length below four is the same class of defect reached by
% another route: the remaining count is Length - 4 with no lower bound,
% so a length of 0..3 asks the payload loop for a negative number of
% bytes, which neither of its clauses accepts.
%
% All four are reachable from anything that is not a healthy server: a
% connection reset mid-message, a proxy that truncates, a port that
% answers with something that is not this protocol. None needs a server
% to reproduce, which is why this test builds the bytes itself.
:- use_module('../postgresql', [get_bytes/2]).
:- use_module(library(dif)).
:- use_module(library(files)).
:- use_module(library(format)).
:- use_module(library(reif)).

report(Name, ok) :-
    format("  ok     ~w~n", [Name]).
report(Name, fail(Why)) :-
    format("  FAIL   ~w: ~w~n", [Name, Why]).

fixture_path("/tmp/postgresql-prolog-message-framing.bin").

write_bytes(_Stream, []).
write_bytes(Stream, [Byte|Bytes]) :-
    put_byte(Stream, Byte),
    write_bytes(Stream, Bytes).

% Reading one message out of a stream of exactly these bytes, with the
% three possible answers named rather than left to the caller's shape.
read_one_message(Bytes, Outcome) :-
    fixture_path(Path),
    open(Path, write, Writer, [type(binary)]),
    write_bytes(Writer, Bytes),
    close(Writer),
    open(Path, read, Reader, [type(binary)]),
    catch(
        once(read_outcome(Reader, Outcome)),
        Error,
        Outcome = threw(Error)
    ),
    close_quietly(Reader),
    remove_quietly(Path).

read_outcome(Stream, read(Message)) :-
    get_bytes(Stream, Message).
read_outcome(Stream, failed_silently) :-
    \+ get_bytes(Stream, _Message).

close_quietly(Stream) :-
    once(closed(Stream)).

closed(Stream) :-
    catch(close(Stream), _, true).

remove_quietly(Path) :-
    once(removed(Path)).

removed(Path) :-
    delete_file(Path).
removed(Path) :-
    \+ delete_file(Path).

% Every malformed case owes the caller the same thing: a
% wire_silent_failure it can catch. Dispatching on the outcome keeps
% each case's expectation in one place.
named_failure(threw(wire_silent_failure(_)), ok).
named_failure(threw(Other), fail(threw_something_else(Other))) :-
    dif(Other, wire_silent_failure(_)).
named_failure(failed_silently, fail(failed_instead_of_throwing)).
named_failure(read(Message), fail(accepted_it_and_read(Message))).

% A well-formed message: type byte 'R' (82), declared length 8, four
% payload bytes. Nothing about the fixes may disturb this.
well_formed(Outcome) :-
    read_one_message([82, 0, 0, 0, 8, 1, 2, 3, 4], Read),
    well_formed_outcome(Read, Outcome).

well_formed_outcome(read([82, 0, 0, 0, 8, 1, 2, 3, 4]), ok).
well_formed_outcome(read(Other), fail(read_back_as(Other))) :-
    dif(Other, [82, 0, 0, 0, 8, 1, 2, 3, 4]).
well_formed_outcome(failed_silently, fail(a_well_formed_message_failed)).
well_formed_outcome(threw(Error), fail(threw(Error))).

% A declared length of 8 promises four payload bytes; only two follow.
% This is the case that read back two -1 bytes as though they were data.
truncated_payload(Outcome) :-
    read_one_message([82, 0, 0, 0, 8, 1, 2], Read),
    named_failure(Read, Outcome).

% The connection closes before the type byte arrives.
closed_before_anything(Outcome) :-
    read_one_message([], Read),
    named_failure(Read, Outcome).

% The type byte arrives, then nothing -- the length is cut in half.
closed_in_the_header(Outcome) :-
    read_one_message([82], Read),
    named_failure(Read, Outcome).

% A declared length of 3 is shorter than the four length bytes it is
% counted in.
length_below_header(Outcome) :-
    read_one_message([82, 0, 0, 0, 3, 1, 2, 3], Read),
    named_failure(Read, Outcome).

main :-
    format("message framing contract~n", []),
    well_formed(O1),
    report('a well-formed message still reads back byte for byte', O1),
    truncated_payload(O2),
    report('EOF mid-payload throws   <-- never -1 smuggled in as a byte', O2),
    closed_before_anything(O3),
    report('a connection closed before anything throws', O3),
    closed_in_the_header(O4),
    report('a connection closed inside the header throws', O4),
    length_below_header(O5),
    report('a declared length below the header throws', O5),
    halt.

:- initialization(main).
