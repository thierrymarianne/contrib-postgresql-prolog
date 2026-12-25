:- module(scram, [do_scram_sha_256_after_offer/3]).

/**
SCRAM-SHA-256 SASL authentication for the PostgreSQL wire protocol.

Implements the client side of the SASL exchange specified by
[RFC 5802](https://www.rfc-editor.org/rfc/rfc5802) and
[RFC 7677](https://www.rfc-editor.org/rfc/rfc7677), as carried by
PostgreSQL's `AuthenticationSASL` / `AuthenticationSASLContinue` /
`AuthenticationSASLFinal` messages.

The handshake exchanges four SASL messages:

- *client-first* (`SASLInitialResponse`) carrying the client nonce
- *server-first* (`R(11) AuthenticationSASLContinue`) with the combined
  nonce, salt and iteration count
- *client-final* (`SASLResponse`) carrying the client proof
- *server-final* (`R(12) AuthenticationSASLFinal`) with the server signature

The module uses `gs2-cbind-flag = "n"` (no channel binding) and omits the
authzid, so the GS2 header is `n,,` and the base64 channel binding is
`biws`. Cryptographic primitives come from `library(crypto)`; PBKDF2 is
implemented locally on top of `hmac_sha256/3`.
*/

:- use_module(library(charsio)).
:- use_module(library(crypto)).
:- use_module(library(lists)).
:- use_module(library(format)).
:- use_module(library(dcgs)).
:- use_module(library(reif)).
:- use_module(library(dif)).
:- use_module(library(os)).
:- use_module(library(files)).
:- use_module(library(iso_ext)).

:- use_module(messages, [
    auth_method/2,
    sasl_initial_response_message/3,
    sasl_response_message/2
]).

% Reads bytes from Stream the same way postgresql.pl get_bytes/2 does.
:- use_module(types, [int32/2]).

% ---------- SCRAM message grammar (RFC 5802 §7) ------------------
% We use gs2-cbind-flag = "n" (no channel binding) and omit authzid,
% so gs2-header = "n,," and channel-binding base64 = "biws".
% Each rule below mirrors one ABNF production.

client_first_message(User, Nonce) -->
    gs2_header,
    client_first_message_bare(User, Nonce).

gs2_header --> "n,,".

client_first_message_bare(User, Nonce) -->
    username(User), ",", nonce(Nonce).

username(SaslName) --> "n=", seq(SaslName).
nonce(Printable)   --> "r=", seq(Printable).

channel_binding --> "c=biws".

client_final_message_without_proof(Nonce) -->
    channel_binding, ",", nonce(Nonce).

proof(Base64) --> "p=", seq(Base64).

client_final_message(Nonce, Base64Proof) -->
    client_final_message_without_proof(Nonce), ",", proof(Base64Proof).

% AuthMessage = client-first-message-bare "," server-first-message ","
%               client-final-message-without-proof
auth_message(User, ClientNonce, ServerFirst, CombinedNonce) -->
    client_first_message_bare(User, ClientNonce), ",",
    seq(ServerFirst), ",",
    client_final_message_without_proof(CombinedNonce).

%% do_scram_sha_256_after_offer(+Stream, +User, +Password)
%
% Performs SCRAM-SHA-256 SASL authentication on a PostgreSQL wire-protocol
% `Stream` that has just received an `R(10) AuthenticationSASL` message
% advertising `SCRAM-SHA-256`.
%
% Sends `SASLInitialResponse` with the client-first message, parses the
% server-first message returned in `R(11)`, derives the salted password via
% PBKDF2-HMAC-SHA-256, sends the client proof in `SASLResponse`, and finally
% verifies the server signature returned in `R(12) AuthenticationSASLFinal`.
%
% On success the stream is left positioned to read the next
% `R(0) AuthenticationOk`, after which the caller should proceed to
% `ReadyForQuery`.
%
% Throws:
%
% - `scram_invalid_server_nonce` when the combined nonce does not extend the
%   client nonce
% - `scram_server_signature_mismatch` when the server signature does not match
%   the value expected from `ServerKey`
% - `scram_server_error(Err)` when the server reports an `e=<error>` in the
%   final message
%
% References:
%
% - [RFC 5802](https://www.rfc-editor.org/rfc/rfc5802) (SCRAM)
% - [RFC 7677](https://www.rfc-editor.org/rfc/rfc7677) (SCRAM-SHA-256)
% - PostgreSQL protocol: SASL Authentication
do_scram_sha_256_after_offer(Stream, User, Password) :-
    % --- client-first-message ---
    client_nonce_chars(ClientNonce),
    phrase(client_first_message(User, ClientNonce), ClientFirst),

    sasl_initial_response_message("SCRAM-SHA-256", ClientFirst, InitBytes),
    put_bytes(Stream, InitBytes),

    % --- server-first-message in R(11) ---
    get_message_bytes(Stream, ContinueMsg),
    auth_method(ContinueMsg, sasl_continue(ServerFirstBytes)),
    chars_utf8bytes(ServerFirst, ServerFirstBytes),
    parse_server_first(ServerFirst, ServerNonce, SaltBytes, Iterations),

    % Sanity: server must echo our client nonce as a prefix.
    client_nonce_echoed(ClientNonce, ServerNonce),

    % --- compute keys ---
    chars_utf8bytes(Password, PasswordBytes),
    salted_password(PasswordBytes, SaltBytes, Iterations, SaltedPassword),

    hmac_sha256(SaltedPassword, "Client Key", ClientKey),
    sha256_bytes(ClientKey, StoredKey),

    % AuthMessage = client-first-message-bare "," server-first-message ","
    %               client-final-message-without-proof  (RFC 5802 §3)
    phrase(auth_message(User, ClientNonce, ServerFirst, ServerNonce), AuthMessageChars),

    hmac_sha256(StoredKey, AuthMessageChars, ClientSignature),
    bytes_xor(ClientKey, ClientSignature, ClientProof),

    bytes_to_chars(ClientProof, ClientProofChars),
    chars_base64(ClientProofChars, ClientProofB64, []),

    phrase(client_final_message(ServerNonce, ClientProofB64), ClientFinal),

    sasl_response_message(ClientFinal, FinalBytes),
    put_bytes(Stream, FinalBytes),

    % --- server-final-message in R(12) ---
    get_message_bytes(Stream, FinalMsg),
    auth_method(FinalMsg, sasl_final(ServerFinalBytes)),
    chars_utf8bytes(ServerFinal, ServerFinalBytes),
    parse_server_final(ServerFinal, ServerSigB64),
    chars_base64(ServerSigChars, ServerSigB64, []),
    chars_to_bytes(ServerSigChars, ServerSigBytes),

    % Verify server signature
    hmac_sha256(SaltedPassword, "Server Key", ServerKey),
    hmac_sha256(ServerKey, AuthMessageChars, ExpectedServerSig),

    if_(dif(ServerSigBytes, ExpectedServerSig),
        throw(scram_server_signature_mismatch),
        true
    ).


% ---------------------------------------------------------------- helpers

%% get_message_bytes(+Stream, -Bytes)
%
% Reads a single PostgreSQL protocol message from `Stream` as the byte list
% `[TypeByte, L3, L2, L1, L0, Body...]`, where the `int32(L3..L0)` length
% includes itself but not the type byte.
get_message_bytes(Stream, Bytes) :-
    get_byte(Stream, BType),
    get_byte(Stream, B3),
    get_byte(Stream, B2),
    get_byte(Stream, B1),
    get_byte(Stream, B0),
    int32(Length, [B3,B2,B1,B0]),
    Remaining is Length - 4,
    get_n_bytes(Stream, Remaining, Body),
    append([BType,B3,B2,B1,B0], Body, Bytes).

get_n_bytes(_, 0, []) :- !.
get_n_bytes(Stream, N, [B|Bs]) :-
    N > 0,
    get_byte(Stream, B),
    N1 is N - 1,
    get_n_bytes(Stream, N1, Bs).

put_bytes(_, []).
put_bytes(Stream, [B|Bs]) :-
    put_byte(Stream, B),
    put_bytes(Stream, Bs).

%% client_nonce_chars(-Nonce)
%
% A printable-ASCII nonce: 18 random bytes base64-encoded with the URL
% charset and no padding (24 chars, no `/`).
client_nonce_chars(Nonce) :-
    crypto_n_random_bytes(18, RandBytes),
    bytes_to_chars(RandBytes, RandChars),
    chars_base64(RandChars, NonceWithMaybeSlash, [padding(false), charset(url)]),
    Nonce = NonceWithMaybeSlash.

bytes_to_chars([], []).
bytes_to_chars([B|Bs], [C|Cs]) :- char_code(C, B), bytes_to_chars(Bs, Cs).

chars_to_bytes([], []).
chars_to_bytes([C|Cs], [B|Bs]) :- char_code(C, B), chars_to_bytes(Cs, Bs).

%% bytes_xor(+As, +Bs, -Cs)
%
% Element-wise XOR of two byte lists of equal length: `C[i] = A[i] xor B[i]`.
bytes_xor([], [], []).
bytes_xor([A|As], [B|Bs], [C|Cs]) :-
    C is xor(A, B),
    bytes_xor(As, Bs, Cs).

%% sha256_bytes(+InputBytes, -OutputBytes)
%
% SHA-256 over a byte list, returning the 32-byte digest as a byte list.
sha256_bytes(InputBytes, OutputBytes) :-
    bytes_to_chars(InputBytes, InputChars),
    crypto_data_hash(InputChars, Hex, [algorithm(sha256), encoding(octet)]),
    hex_bytes(Hex, OutputBytes).

%% hmac_sha256(+KeyBytes, +Data, -MacBytes)
%
% HMAC-SHA-256 with key `KeyBytes` (a byte list) over `Data`. `Data` may be
% either a list of chars or a list of bytes (0..255); byte input is converted
% to octet-chars before being fed to `crypto_data_hash/3` with
% `encoding(octet)`.
hmac_sha256(KeyBytes, DataChars, MacBytes) :-
    octet_chars(DataChars, OctetChars),
    crypto_data_hash(OctetChars, Hex, [algorithm(sha256), hmac(KeyBytes), encoding(octet)]),
    hex_bytes(Hex, MacBytes).

%% data_is_bytes(+List)
%
% Succeeds when `List` looks like a byte list: a non-empty list whose first
% element is an integer in `0..255`. Used by `hmac_sha256/3` to decide whether
% to convert input to octet-chars.
data_is_bytes([H|_]) :- integer(H), H >= 0, H =< 255.

%% pbkdf2_hmac_sha256(+PasswordBytes, +SaltBytes, +Iterations, +DkLen, -DK)
%
% PBKDF2 with HMAC-SHA-256 as the underlying PRF, per
% [RFC 8018](https://www.rfc-editor.org/rfc/rfc8018). Only `DkLen = 32` (a
% single output block) is supported, which is what SCRAM-SHA-256 requires.
pbkdf2_hmac_sha256(Password, Salt, Iterations, 32, DK) :-
    int32_be_bytes(1, IndexBytes),
    append(Salt, IndexBytes, FirstBlockInput),
    hmac_sha256(Password, FirstBlockInput, U1),
    pbkdf2_iterate(Password, U1, U1, Iterations, 1, DK).

pbkdf2_iterate(_, _, Acc, MaxIter, MaxIter, Acc) :- !.
pbkdf2_iterate(Password, Prev, Acc, MaxIter, I, DK) :-
    I < MaxIter,
    hmac_sha256(Password, Prev, Next),
    bytes_xor(Acc, Next, Acc1),
    I1 is I + 1,
    pbkdf2_iterate(Password, Next, Acc1, MaxIter, I1, DK).

% ---------------------------------------------------- SaltedPassword cache
%
% RFC 5802 §5.1: "the client can store the SaltedPassword ... for later
% reauthentication to the same service, as it is likely that the server is
% going to advertise the same salt value upon reauthentication." PostgreSQL
% keeps one verifier per role, so its salt and iteration count are the same
% at every connection; the 4,096 PBKDF2 rounds computed in Prolog are what a
% connection costs (1.2 s of CPU on an Apple M-series host, measured), and
% they need not be paid twice.
%
% The cache is OFF unless PGPROLOG_SCRAM_CACHE names a file. Each entry is
% keyed by the salt (hex), the iteration count and the SHA-256 of the
% password (hex): the password itself is never written. The value is
% password-equivalent for that server, so the file is created mode 600 under
% umask 077 (a directory it creates is 700). An entry whose key does not
% match is ignored; a missing, unreadable or corrupt file is read as empty;
% a failed write is ignored. The connection never fails because of the cache.

%% salted_password(+PasswordBytes, +SaltBytes, +Iterations, -SaltedPassword)
%
% Hi(password, salt, i) of RFC 5802 §2.2: from the cache file named by
% PGPROLOG_SCRAM_CACHE when it holds this (salt, i, password fingerprint),
% else computed by PBKDF2 and then recorded there.
salted_password(PasswordBytes, SaltBytes, Iterations, SaltedPassword) :-
    findall(File, getenv("PGPROLOG_SCRAM_CACHE", File), Files),
    salted_password_(Files, PasswordBytes, SaltBytes, Iterations, SaltedPassword).

%% salted_password_(+Files, +PasswordBytes, +SaltBytes, +Iterations, -SaltedPassword)
%
% Dispatch on the cache setting: unset or empty computes; a file name looks
% the key up first.
salted_password_([], PasswordBytes, SaltBytes, Iterations, SaltedPassword) :-
    pbkdf2_hmac_sha256(PasswordBytes, SaltBytes, Iterations, 32, SaltedPassword).
salted_password_([[]], PasswordBytes, SaltBytes, Iterations, SaltedPassword) :-
    pbkdf2_hmac_sha256(PasswordBytes, SaltBytes, Iterations, 32, SaltedPassword).
salted_password_([[C|Cs]], PasswordBytes, SaltBytes, Iterations, SaltedPassword) :-
    cache_key(PasswordBytes, SaltBytes, Iterations, Key),
    cache_entries([C|Cs], Entries),
    cache_hits(Entries, Key, Hits),
    hit_or_computed(Hits, Key, [C|Cs], Entries, PasswordBytes, SaltBytes, Iterations, SaltedPassword).

%% cache_key(+PasswordBytes, +SaltBytes, +Iterations, -Key)
%
% key(SaltHex, Iterations, FingerprintHex): the fingerprint is the SHA-256 of
% the password bytes, so the key says which password without holding it.
cache_key(PasswordBytes, SaltBytes, Iterations, key(SaltHex, Iterations, Fingerprint)) :-
    hex_bytes(SaltHex, SaltBytes),
    bytes_to_chars(PasswordBytes, PasswordChars),
    crypto_data_hash(PasswordChars, Fingerprint, [algorithm(sha256), encoding(octet)]).

%% cache_hits(+Entries, +Key, -Hits)
%
% The hex SaltedPassword of every entry recorded under Key.
cache_hits(Entries, key(Salt, Iterations, Fingerprint), Hits) :-
    findall(Hex, member(scram_salted_password(Salt, Iterations, Fingerprint, Hex), Entries), Hits).

%% hit_or_computed(+Hits, +Key, +File, +Entries, +PasswordBytes, +SaltBytes, +Iterations, -SaltedPassword)
%
% A hit is decoded and used; no hit computes PBKDF2 and records the result.
hit_or_computed([Hex|_], _, _, _, _, _, _, SaltedPassword) :-
    hex_bytes(Hex, SaltedPassword).
hit_or_computed([], Key, File, Entries, PasswordBytes, SaltBytes, Iterations, SaltedPassword) :-
    pbkdf2_hmac_sha256(PasswordBytes, SaltBytes, Iterations, 32, SaltedPassword),
    findall(done, catch(cache_record(File, Key, SaltedPassword, Entries), _, false), _).

%% cache_entries(+File, -Entries)
%
% The well-formed entries of File; [] when it is missing, unreadable or does
% not parse. Never throws, never fails.
cache_entries(File, Entries) :-
    findall(Es, catch(cache_file_terms(File, Es), _, false), Found),
    first_or_empty(Found, Terms),
    findall(E, ( member(E, Terms), cache_entry_valid(E) ), Entries).

%% first_or_empty(+Lists, -List)
%
% The first of Lists, or [] when there is none.
first_or_empty([], []).
first_or_empty([L|_], L).

%% cache_file_terms(+File, -Terms)
%
% Every term of File, read until its end.
cache_file_terms(File, Terms) :-
    atom_chars(Atom, File),
    setup_call_cleanup(open(Atom, read, Stream), read_terms(Stream, Terms), close(Stream)).

%% read_terms(+Stream, -Terms)
%
% The terms of Stream up to end_of_file.
read_terms(Stream, Terms) :-
    read_term(Stream, Term, []),
    read_terms_(Term, Stream, Terms).

%% read_terms_(+Term, +Stream, -Terms)
%
% end_of_file ends the list; any other term is kept and reading goes on.
read_terms_(end_of_file, _, []) :- !.
read_terms_(Term, Stream, [Term|Terms]) :-
    read_terms(Stream, Terms).

%% cache_entry_valid(+Term)
%
% scram_salted_password(SaltHex, Iterations, FingerprintHex, SaltedPasswordHex)
% with lower-case hex fields, a positive integer count, and 32-byte digests.
cache_entry_valid(scram_salted_password(Salt, Iterations, Fingerprint, Hex)) :-
    hex_chars(Salt),
    integer(Iterations),
    Iterations > 0,
    length(Fingerprint, 64),
    hex_chars(Fingerprint),
    length(Hex, 64),
    hex_chars(Hex).

%% hex_chars(+Chars)
%
% Chars is a proper list of lower-case hexadecimal digits.
hex_chars(Chars) :-
    is_list_(Chars),
    maplist(hex_char, Chars).

%% is_list_(+Term)
%
% Term is a proper list (a partial list or another term fails).
is_list_(Term) :-
    catch(length(Term, _), _, false),
    ground(Term).

%% hex_char(+Char)
%
% Char is one of 0-9 a-f.
hex_char(C) :-
    atom(C),
    memberd_t(C, "0123456789abcdef", true).

%% cache_record(+File, +Key, +SaltedPassword, +Entries)
%
% Write the new entry first, then up to 15 others whose key differs. Its
% caller runs it under catch/3 and ignores a failure: the connection does not
% depend on the cache being written.
cache_record(File, key(Salt, Iterations, Fingerprint), SaltedPassword, Entries) :-
    hex_bytes(Hex, SaltedPassword),
    findall(E, ( member(E, Entries), entry_other_key(E, Salt, Iterations, Fingerprint) ), Others),
    first_n(15, Others, Kept),
    cache_write(File, [scram_salted_password(Salt, Iterations, Fingerprint, Hex)|Kept]).

%% entry_other_key(+Entry, +Salt, +Iterations, +Fingerprint)
%
% Entry is recorded under another key than (Salt, Iterations, Fingerprint).
entry_other_key(scram_salted_password(S, I, F, _), Salt, Iterations, Fingerprint) :-
    dif(k(S, I, F), k(Salt, Iterations, Fingerprint)).

%% first_n(+N, +List, -Prefix)
%
% The first N elements of List, or all of them when it is shorter.
first_n(_, [], []).
first_n(N, [_|_], []) :- N =< 0.
first_n(N, [X|Xs], [X|Ys]) :- N > 0, N1 is N - 1, first_n(N1, Xs, Ys).

%% cache_write(+File, +Entries)
%
% Replace File by Entries atomically: a temporary file beside it is created
% empty and mode 600 under umask 077 (its directory, when created, 700),
% filled, then renamed over File. The temporary is removed if anything fails.
cache_write(File, Entries) :-
    pid(Pid),
    number_chars(Pid, PidChars),
    append(File, ".tmp.", Prefix),
    append(Prefix, PidChars, Tmp),
    setenv("PGPROLOG_SCRAM_CACHE_TMP", Tmp),
    shell("umask 077 && mkdir -p \"$(dirname \"$PGPROLOG_SCRAM_CACHE_TMP\")\" && rm -f \"$PGPROLOG_SCRAM_CACHE_TMP\" && : > \"$PGPROLOG_SCRAM_CACHE_TMP\" && chmod 600 \"$PGPROLOG_SCRAM_CACHE_TMP\"", Status),
    unsetenv("PGPROLOG_SCRAM_CACHE_TMP"),
    findall(done, catch(cache_fill(Status, Tmp, File, Entries), _, false), Done),
    findall(done, catch(delete_file(Tmp), _, false), _),
    Done = [done|_].

%% cache_fill(+Status, +Tmp, +File, +Entries)
%
% With the temporary created (Status 0), write Entries into it and rename it
% over File.
cache_fill(0, Tmp, File, Entries) :-
    atom_chars(Atom, Tmp),
    setup_call_cleanup(open(Atom, write, Stream), cache_put(Stream, Entries), close(Stream)),
    rename_file(Tmp, File).

%% cache_put(+Stream, +Entries)
%
% One entry term per line, its hex fields as double-quoted strings (hex needs
% no escaping).
cache_put(_, []).
cache_put(Stream, [scram_salted_password(Salt, Iterations, Fingerprint, Hex)|Es]) :-
    format(Stream, "scram_salted_password(\"~s\",~d,\"~s\",\"~s\").~n", [Salt, Iterations, Fingerprint, Hex]),
    cache_put(Stream, Es).

%% int32_be_bytes(+N, -Bytes)
%
% Encodes a 32-bit non-negative integer `N` as a big-endian 4-byte list.
int32_be_bytes(N, [B3,B2,B1,B0]) :-
    B0 is N /\ 255,
    B1 is (N >> 8) /\ 255,
    B2 is (N >> 16) /\ 255,
    B3 is (N >> 24) /\ 255.

%% parse_server_first(+Chars, -CombinedNonce, -SaltBytes, -Iterations)
%
% Parses a server-first message of the form
% `r=<nonce>,s=<base64-salt>,i=<iter>`, returning the combined nonce, the
% decoded salt as bytes, and the iteration count as an integer. The optional
% `m=` mandatory-extensions attribute is ignored if present.
parse_server_first(Chars, Nonce, SaltBytes, Iterations) :-
    split_on(Chars, ',', Parts),
    member(NoncePart, Parts), append("r=", Nonce, NoncePart), !,
    member(SaltPart, Parts), append("s=", SaltB64, SaltPart), !,
    member(IterPart, Parts), append("i=", IterChars, IterPart), !,
    chars_base64(SaltChars, SaltB64, []),
    chars_to_bytes(SaltChars, SaltBytes),
    number_chars(Iterations, IterChars).

%% parse_server_final(+Chars, -ServerSigB64)
%
% On success, extracts the `v=<base64-signature>` server signature from a
% server-final message. Throws `scram_server_error(Err)` when the server
% reported an `e=<error>` instead.
parse_server_final(Chars, ServerSigB64) :-
    split_on(Chars, ',', Parts),
    server_error_parts(Parts, Errors),
    no_server_error(Errors),
    member(VPart, Parts), append("v=", ServerSigB64, VPart), !.

% Collect any e=<error> parts first, then dispatch on whether there were
% any: two clauses over the list, rather than an if-then-else on a
% member/2 probe.
server_error_parts(Parts, Errors) :-
    findall(Err, (member(Part, Parts), append("e=", Err, Part)), Errors).

no_server_error([]).
no_server_error([Err|_]) :-
    throw(scram_server_error(Err)).

% The server must echo our client nonce as a prefix of its own. prefix_flag/3
% computes that as a value, so the check is two clauses on the value instead
% of an if-then-else around append/3.
client_nonce_echoed(ClientNonce, ServerNonce) :-
    prefix_flag(ClientNonce, ServerNonce, Flag),
    nonce_flag_checked(Flag).

prefix_flag([], _Ys, true).
prefix_flag([_|_], [], false).
prefix_flag([X|Xs], [Y|Ys], Flag) :-
    X == Y,
    prefix_flag(Xs, Ys, Flag).
prefix_flag([X|_Xs], [Y|_Ys], false) :-
    X \== Y.

nonce_flag_checked(true).
nonce_flag_checked(false) :-
    throw(scram_invalid_server_nonce).

% Data already given as bytes is converted to octet-chars; data given as
% chars is passed through. data_is_bytes/1 requires an integer head and
% atom/1 an atom, so the clauses are exclusive without a guard between them.
octet_chars([], []).
octet_chars([B|Bs], OctetChars) :-
    data_is_bytes([B|Bs]),
    bytes_to_chars([B|Bs], OctetChars).
octet_chars([C|Cs], [C|Cs]) :-
    atom(C).

%% split_on(+Chars, +SepChar, -Parts)
%
% Splits the char list `Chars` on every occurrence of `SepChar`, producing
% `Parts` as the list of separator-free segments (a trailing empty segment is
% omitted because the base case returns the remainder as a single part).
split_on(Chars, Sep, [Part|Rest]) :-
    append(Part, [Sep|Tail], Chars),
    \+ member(Sep, Part),
    !,
    split_on(Tail, Sep, Rest).
split_on(Chars, _, [Chars]).
