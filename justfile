test: psql-up && psql-down
	for t in tests/*.pl; do echo "--- $t ---"; scryer-prolog "$t" || exit 1; done

test-scram: psql-up
	DATABASE_HOST=127.0.0.1 \
	DATABASE_PORT=5433 \
	DATABASE_USERNAME=postgres \
	DATABASE_PASSWORD=postgres \
	DATABASE_DB_NAME=postgres \
	scryer-prolog ./scram_test.pl -g 'run_test'

test-scram: psql-up
	scryer-prolog ./scram_test.pl -g 'run_test'

# Regression: SCRAM handshake must succeed when scryer's CWD is not
# this package root (the case every downstream submodule consumer
# hits). Runs from /tmp so any runtime relative `use_module(_)` in
# postgresql.pl is forced to resolve against a CWD with no package
# files in it.
test-scram-cwd-independence: psql-up
	REPO=$(pwd) && cd /tmp && \
	DATABASE_HOST=127.0.0.1 \
	DATABASE_PORT=5433 \
	DATABASE_USERNAME=postgres \
	DATABASE_PASSWORD=postgres \
	DATABASE_DB_NAME=postgres \
	scryer-prolog "$REPO/tests/scram_handshake_cwd_independence_test.pl" -g 'run_test'

# Hermetic: needs no server. Every case is built byte by byte, which is
# the only way to exercise a connection that closes mid-message.
test-message-framing:
	scryer-prolog ./tests/message_framing_contract.pl

# Hermetic: the SCRAM SaltedPassword cache, no server.
test-scram-cache:
	scryer-prolog ./tests/scram_salted_password_cache.pl

psql-up:
	docker-compose up -d postgres postgres-scram

psql-down:
	docker-compose down
