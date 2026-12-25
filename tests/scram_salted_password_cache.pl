%% The SaltedPassword cache of scram.pl, exercised without a server.
%
% RFC 5802 §5.1 lets a client keep SaltedPassword = Hi(password, salt, i)
% for a server that advertises the same salt again, which PostgreSQL does:
% one verifier per role. scram:salted_password/4 reads and writes that
% cache only when PGPROLOG_SCRAM_CACHE names a file. Each case below sets
% the variable to a file in a fresh directory and calls the predicate the
% handshake calls, so no connection is needed.
%
% A seeded entry carries a value PBKDF2 would never produce and, in the
% warm case, a round count PBKDF2 could not finish: getting that value
% back is the proof that the derivation was skipped.
:- use_module('../scram').
:- use_module(library(crypto)).
:- use_module(library(charsio)).
:- use_module(library(dcgs)).
:- use_module(library(format)).
:- use_module(library(lists)).
:- use_module(library(os)).
:- use_module(library(pio)).

report(Name, ok) :-
    format("  ok     ~w~n", [Name]).
report(Name, fail(Why)) :-
    format("  FAIL   ~w: ~q~n", [Name, Why]).

% Run Goal; an exception is reported with its term, never mapped to a
% plain failure.
run(Name, Goal) :-
    catch(outcome(Goal, Outcome), Error, Outcome = fail(threw(Error))),
    report(Name, Outcome).

outcome(Goal, ok) :- call(Goal), !.
outcome(_, fail(goal_failed)).

password("correct horse battery staple").
salt_hex("5b6d99689d12358eec904b14123afa81").
% Few rounds keep the computing cases fast; the cache is keyed by the
% count, so its value does not matter here.
rounds(64).
% A SaltedPassword no derivation of the inputs above produces.
fake_hex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff").

password_bytes(Bytes) :-
    password(P),
    chars_utf8bytes(P, Bytes).

fingerprint(Hex) :-
    password(P),
    crypto_data_hash(P, Hex, [algorithm(sha256), encoding(octet)]).

computed(Rounds, SaltedPassword) :-
    password_bytes(P),
    salt_hex(S), hex_bytes(S, Salt),
    scram:pbkdf2_hmac_sha256(P, Salt, Rounds, 32, SaltedPassword).

derive(Rounds, SaltedPassword) :-
    password_bytes(P),
    salt_hex(S), hex_bytes(S, Salt),
    scram:salted_password(P, Salt, Rounds, SaltedPassword).

% --- scratch directory --------------------------------------------------

base_dir(Dir) :-
    pid(Pid),
    number_chars(Pid, PidChars),
    append("/tmp/postgresql-prolog-scram-cache-test.", PidChars, Dir).

% A cache file in a directory that does not exist yet, named by an atom.
fresh_cache(Name, File) :-
    base_dir(Base),
    atom_chars(Name, NameChars),
    append(Base, [/|NameChars], Dir),
    append(Dir, "/cache", File),
    setenv_("PGPROLOG_SCRAM_CACHE", File).

% setenv/2 on a copy: handed some strings built by append/3 in a caller,
% Scryer v0.10 panics (Option::unwrap on None in system_calls.rs).
setenv_(Name, Value) :-
    copy_term(Value, Copy),
    setenv(Name, Copy).

sh(Command, Path) :-
    setenv_("SCRAM_TEST_PATH", Path),
    shell(Command, Status),
    Status = 0.

seed(File, Entries) :-
    sh("mkdir -p \"$(dirname \"$SCRAM_TEST_PATH\")\"", File),
    atom_chars(Atom, File),
    open(Atom, write, Stream),
    maplist(put_entry(Stream), Entries),
    close(Stream).

put_entry(Stream, e(Salt, Rounds, Fingerprint, Hex)) :-
    format(Stream, "scram_salted_password(\"~s\",~d,\"~s\",\"~s\").~n", [Salt, Rounds, Fingerprint, Hex]).
put_entry(Stream, raw(Chars)) :-
    format(Stream, "~s~n", [Chars]).

file_chars(File, Chars) :-
    phrase_from_file(seq(Chars), File).

contains(Haystack, Needle) :-
    append(_, Rest, Haystack),
    append(Needle, _, Rest),
    !.

% --- cases --------------------------------------------------------------

% A cold cache computes PBKDF2, then records it in a mode 600 file in a
% directory it creates mode 700.
cold_computes_and_writes :-
    fresh_cache(cold, File),
    rounds(R),
    derive(R, Got),
    computed(R, Got),
    sh("[ \"$(ls -l \"$SCRAM_TEST_PATH\" | cut -c1-10)\" = \"-rw-------\" ]", File),
    sh("[ \"$(ls -ld \"$(dirname \"$SCRAM_TEST_PATH\")\" | cut -c1-10)\" = \"drwx------\" ]", File),
    file_chars(File, Chars),
    salt_hex(S), contains(Chars, S),
    hex_bytes(GotHex, Got), contains(Chars, GotHex).

% The file holds the salt, the count, a fingerprint and the derived key:
% neither the password nor its hex encoding.
password_never_written :-
    fresh_cache(secret, File),
    rounds(R),
    derive(R, _),
    file_chars(File, Chars),
    password(P),
    \+ contains(Chars, P),
    password_bytes(PB), hex_bytes(PHex, PB),
    \+ contains(Chars, PHex),
    fingerprint(F), contains(Chars, F).

% A warm entry is returned as recorded: with 10,000,000 rounds PBKDF2
% would not finish, and its result could not be the seeded value. A hit
% leaves the file as it was.
warm_skips_pbkdf2 :-
    fresh_cache(warm, File),
    salt_hex(S), fingerprint(F), fake_hex(H),
    seed(File, [e(S, 10000000, F, H)]),
    file_chars(File, Before),
    derive(10000000, Got),
    hex_bytes(H, Fake),
    Got == Fake,
    file_chars(File, After),
    Before == After.

% An entry differing only in salt, rounds or fingerprint is not used.
mismatch_not_used(Which) :-
    fresh_cache(Which, File),
    rounds(R), salt_hex(S), fingerprint(F), fake_hex(H),
    mismatched(Which, S, R, F, Entry),
    seed(File, [Entry]),
    derive(R, Got),
    computed(R, Got),
    hex_bytes(H, Fake),
    Got \== Fake.

mismatched(salt, _, R, F, e("00000000000000000000000000000000", R, F, H)) :- fake_hex(H).
mismatched(rounds, S, R, F, e(S, R1, F, H)) :- R1 is R + 1, fake_hex(H).
mismatched(fingerprint, S, R, _, e(S, R, "0000000000000000000000000000000000000000000000000000000000000000", H)) :- fake_hex(H).

% A file that does not parse is read as empty: the key is computed, and
% the file is replaced by one holding a valid entry.
corrupt_falls_back :-
    fresh_cache(corrupt, File),
    seed(File, [raw("scram_salted_password(\"ab\", (((")]),
    rounds(R),
    derive(R, Got),
    computed(R, Got),
    file_chars(File, Chars),
    hex_bytes(GotHex, Got), contains(Chars, GotHex).

% A malformed value under the right key is ignored, not decoded.
malformed_value_ignored :-
    fresh_cache(malformed, File),
    salt_hex(S), fingerprint(F), rounds(R),
    seed(File, [e(S, R, F, "zz")]),
    derive(R, Got),
    computed(R, Got).

% With PGPROLOG_SCRAM_CACHE empty nothing is read or written.
off_when_empty :-
    fresh_cache(off, File),
    setenv("PGPROLOG_SCRAM_CACHE", ""),
    rounds(R),
    derive(R, Got),
    computed(R, Got),
    \+ sh("[ -e \"$SCRAM_TEST_PATH\" ]", File).

main :-
    format("SCRAM SaltedPassword cache~n", []),
    run('cold cache computes PBKDF2 and writes a 600 file in a 700 dir', cold_computes_and_writes),
    run('warm entry is used without PBKDF2 and not rewritten', warm_skips_pbkdf2),
    run('entry with another salt is not used', mismatch_not_used(salt)),
    run('entry with another round count is not used', mismatch_not_used(rounds)),
    run('entry with another password fingerprint is not used', mismatch_not_used(fingerprint)),
    run('corrupt cache file falls back to computing', corrupt_falls_back),
    run('malformed value under the right key is ignored', malformed_value_ignored),
    run('cache file never contains the password', password_never_written),
    run('empty PGPROLOG_SCRAM_CACHE reads and writes nothing', off_when_empty),
    base_dir(Base),
    sh("rm -rf \"$SCRAM_TEST_PATH\"", Base),
    halt.

:- initialization(main).
