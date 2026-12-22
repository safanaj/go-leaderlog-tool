#!/usr/bin/env bash
#
# run_tests.sh — verify go-leaderlog-tool is healthy and build the llt binary.
#
# What it does, in order:
#   1. gofmt   : source must be gofmt-clean
#   2. vet     : go vet must pass
#   3. test    : go test ./... must pass (the E34/consensus parity tests)
#   4. build   : produces the ./llt executable
#   5. smoke   : (opt-in) live checks; the default data source is f2lb —
#                the Koios smoke steps below pass --data-source koios explicitly
#
# Optional env vars:
#   KOIOS_API_URL     Koios REST base, e.g. https://api.koios.io/api/v1
#   SMOKE_EPOCH       run `llt --only-nonce` for this epoch (needs network)
#   SMOKE_POOL        bech32 pool id; if set with SMOKE_VRF_SEED, run a full check
#   SMOKE_VRF_SEED    64-hex (32-byte) VRF skey cborhex for the full smoke check
#   SMOKE_DB=1        run the db data-source smoke (needs SMOKE_DB_{CERT,KEY,CA};
#                     optional SMOKE_DB_DSN, SMOKE_DB_EPOCH; with SMOKE_EPOCH +
#                     SMOKE_POOL + SMOKE_VRF_SEED also diffs koios vs db parity)
#   SMOKE_NODE_SOCKET run the node data-source smoke against this N2C socket;
#                     combined with SMOKE_DB=1 it also diffs node vs db parity
#                     at the current epoch (nonce only, or full summaries
#                     with SMOKE_POOL + SMOKE_VRF_SEED)
#   SMOKE_F2LB=1     run the f2lb data-source smoke (optional F2LB_API_URL,
#                     default https://f2lb.bardels.me/api/v0; with SMOKE_EPOCH +
#                     SMOKE_POOL + SMOKE_VRF_SEED also diffs koios vs f2lb parity)
#
# Exit status is non-zero if any mandatory step fails.

set -euo pipefail

cd "$(dirname "$0")"
export GOTOOLCHAIN=auto

pass() { printf '  \033[32mPASS\033[0m  %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; }
step() { printf '\033[1m== %s ==\033[0m\n' "$1"; }

rc=0
check() { # check <label> <cmd...>
  local label="$1"; shift
  step "$label"
  if "$@"; then pass "$label"; else fail "$label"; rc=1; fi
}

# --- 1. gofmt --------------------------------------------------------------
step "gofmt"
if out=$(gofmt -l . 2>&1 | grep -v '^unused/'); [ -n "$out" ]; then
  fail "gofmt: unformatted files"
  echo "$out"
else
  pass "gofmt: all files formatted"
fi

# --- 2. vet ----------------------------------------------------------------
check "go vet" go vet ./...

# --- 3. tests --------------------------------------------------------------
check "go test" go test -count=1 ./...

# --- 4. build the llt executable ------------------------------------------
step "build ./llt"
if go build -ldflags "-X main.version=$(git describe --tags --always --dirty 2>/dev/null)" -o llt .; then
  pass "build ./llt ($(du -h llt | cut -f1))"
else
  fail "build ./llt"; rc=1
fi

# --- 5. optional live smoke tests -----------------------------------------
if [ -n "${SMOKE_EPOCH:-}" ]; then
  step "smoke: nonce for epoch ${SMOKE_EPOCH}"
  nonce=$(./llt --data-source koios --epoch-no "${SMOKE_EPOCH}" --only-nonce 2>/dev/null || true)
  if printf '%s' "${nonce}" | grep -Eq '^[0-9a-f]{64}$'; then
    pass "smoke: nonce = ${nonce}"
  else
    fail "smoke: expected 64-hex nonce, got: ${nonce:-<empty>}"
    rc=1
  fi

  if [ -n "${SMOKE_POOL:-}" ] && [ -n "${SMOKE_VRF_SEED:-}" ]; then
    step "smoke: full slot check epoch ${SMOKE_EPOCH} pool ${SMOKE_POOL}"
    if out=$(./llt --data-source koios --epoch-no "${SMOKE_EPOCH}" \
        --vrf-skey-cborhex "${SMOKE_VRF_SEED}" \
        --pool-id-bech32 "${SMOKE_POOL}" 2>&1); then
      # a JSON summary must contain the AssignedSlots array (the struct has
      # no JSON tags, so the field marshals capitalized)
      if printf '%s' "${out}" | grep -q '"AssignedSlots"'; then
        slots=$(printf '%s' "${out}" | grep -c '"Slot":' || true)
        pass "smoke: full check ran (assigned slots: ${slots})"
      else
        fail "smoke: no JSON summary in output"; rc=1
      fi
    else
      fail "smoke: full check errored: ${out}"; rc=1
    fi
  fi
else
  step "smoke: SKIPPED (set SMOKE_EPOCH to run; add SMOKE_POOL+SMOKE_VRF_SEED for a full check)"
fi

# --- 5b. optional live db (cexplorer Postgres) smoke -----------------------
if [ -n "${SMOKE_DB:-}" ]; then
  if [ -z "${SMOKE_DB_CERT:-}" ] || [ -z "${SMOKE_DB_KEY:-}" ] || [ -z "${SMOKE_DB_CA:-}" ]; then
    fail "smoke db: SMOKE_DB_CERT, SMOKE_DB_KEY and SMOKE_DB_CA are required with SMOKE_DB=1"
    rc=1
  else
    db_flags=(--data-source db --db-cert-file "${SMOKE_DB_CERT}" --db-key-file "${SMOKE_DB_KEY}" --db-ca-cert-file "${SMOKE_DB_CA}")
    if [ -n "${SMOKE_DB_DSN:-}" ]; then
      db_flags+=(--db-dsn "${SMOKE_DB_DSN}")
    fi

    step "smoke: db source nonce"
    epoch_args=()
    if [ -n "${SMOKE_DB_EPOCH:-}" ]; then
      epoch_args=(--epoch-no "${SMOKE_DB_EPOCH}")
    fi
    nonce=$(./llt "${db_flags[@]}" "${epoch_args[@]}" --only-nonce 2>/dev/null || true)
    if printf '%s' "${nonce}" | grep -Eq '^[0-9a-f]{64}$'; then
      pass "smoke: db nonce = ${nonce}"
    else
      fail "smoke: expected 64-hex db nonce, got: ${nonce:-<empty>}"
      rc=1
    fi

    if [ -n "${SMOKE_EPOCH:-}" ] && [ -n "${SMOKE_POOL:-}" ] && [ -n "${SMOKE_VRF_SEED:-}" ]; then
      step "smoke: koios vs db parity (epoch ${SMOKE_EPOCH})"
      # || true: under set -e a failing capture would abort the script
      # instead of showing the diff below.
      koios_out=$(./llt --data-source koios --epoch-no "${SMOKE_EPOCH}" --pool-id-bech32 "${SMOKE_POOL}" --vrf-skey-cborhex "${SMOKE_VRF_SEED}" 2>&1 || true)
      db_out=$(./llt "${db_flags[@]}" --epoch-no "${SMOKE_EPOCH}" --pool-id-bech32 "${SMOKE_POOL}" --vrf-skey-cborhex "${SMOKE_VRF_SEED}" 2>&1 || true)
      if [ "${koios_out}" = "${db_out}" ]; then
        pass "smoke: koios and db summaries are identical"
      else
        fail "smoke: koios and db summaries differ"
        diff <(printf '%s\n' "${koios_out}") <(printf '%s\n' "${db_out}") | head -20 || true
        rc=1
      fi
    fi
  fi
else
  step "smoke db: SKIPPED (set SMOKE_DB=1 + SMOKE_DB_{CERT,KEY,CA} to run)"
fi

# --- 5c. optional live node (N2C socket) smoke -----------------------------
if [ -n "${SMOKE_NODE_SOCKET:-}" ]; then
  step "smoke: node source nonce (socket ${SMOKE_NODE_SOCKET})"
  nonce=$(./llt --data-source node --node-socket "${SMOKE_NODE_SOCKET}" --only-nonce 2>/dev/null || true)
  if printf '%s' "${nonce}" | grep -Eq '^[0-9a-f]{64}$'; then
    pass "smoke: node current-epoch nonce = ${nonce}"
  else
    fail "smoke: expected 64-hex node nonce, got: ${nonce:-<empty>}"
    rc=1
  fi

  # node vs db parity, current epoch: the node source is tip-derived, so
  # both sides run --current through the "Set" stake snapshot (the db side
  # needs db-sync reasonably caught up with the node tip). Without
  # SMOKE_POOL/SMOKE_VRF_SEED only the current-epoch nonce is compared; with
  # them the full leader summaries are diffed.
  if [ -n "${SMOKE_DB:-}" ]; then
    if [ -z "${SMOKE_DB_CERT:-}" ] || [ -z "${SMOKE_DB_KEY:-}" ] || [ -z "${SMOKE_DB_CA:-}" ]; then
      fail "smoke node/db parity: SMOKE_DB_CERT, SMOKE_DB_KEY and SMOKE_DB_CA are required with SMOKE_DB=1"
      rc=1
    else
      db_flags=(--data-source db --db-cert-file "${SMOKE_DB_CERT}" --db-key-file "${SMOKE_DB_KEY}" --db-ca-cert-file "${SMOKE_DB_CA}")
      if [ -n "${SMOKE_DB_DSN:-}" ]; then
        db_flags+=(--db-dsn "${SMOKE_DB_DSN}")
      fi

      if [ -z "${SMOKE_POOL:-}" ] || [ -z "${SMOKE_VRF_SEED:-}" ]; then
        step "smoke: node vs db nonce parity (current epoch)"
        node_nonce=$(./llt --data-source node --node-socket "${SMOKE_NODE_SOCKET}" --only-nonce 2>/dev/null || true)
        db_nonce=$(./llt "${db_flags[@]}" --only-nonce 2>/dev/null || true)
        if [ -n "${node_nonce}" ] && [ "${node_nonce}" = "${db_nonce}" ]; then
          pass "smoke: node and db current-epoch nonces are identical (${node_nonce})"
        else
          fail "smoke: node and db nonces differ (node: ${node_nonce:-<empty>}, db: ${db_nonce:-<empty>})"
          rc=1
        fi
      else
        step "smoke: node vs db parity (current epoch, pool ${SMOKE_POOL})"
        # || true: under set -e a failing capture would abort the script
        # instead of showing the diff below.
        node_out=$(./llt --data-source node --node-socket "${SMOKE_NODE_SOCKET}" --current --pool-id-bech32 "${SMOKE_POOL}" --vrf-skey-cborhex "${SMOKE_VRF_SEED}" 2>&1 || true)
        db_out=$(./llt "${db_flags[@]}" --current --pool-id-bech32 "${SMOKE_POOL}" --vrf-skey-cborhex "${SMOKE_VRF_SEED}" 2>&1 || true)
        if [ "${node_out}" = "${db_out}" ]; then
          pass "smoke: node and db summaries are identical"
        else
          fail "smoke: node and db summaries differ"
          diff <(printf '%s\n' "${node_out}") <(printf '%s\n' "${db_out}") | head -20 || true
          rc=1
        fi
      fi
    fi
  fi
else
  step "smoke node: SKIPPED (set SMOKE_NODE_SOCKET to run)"
fi

# --- 5d. optional live f2lb (website API) smoke ----------------------------
if [ -n "${SMOKE_F2LB:-}" ]; then
  f2lb_url="${F2LB_API_URL:-https://f2lb.bardels.me/api/v0}"
  step "smoke: f2lb source nonce (url ${f2lb_url})"
  nonce=$(./llt --data-source f2lb --f2lb-url "${f2lb_url}" --only-nonce 2>/dev/null || true)
  if printf '%s' "${nonce}" | grep -Eq '^[0-9a-f]{64}$'; then
    pass "smoke: f2lb current-epoch nonce = ${nonce}"
  else
    fail "smoke: expected 64-hex f2lb nonce, got: ${nonce:-<empty>}"
    rc=1
  fi

  if [ -n "${SMOKE_EPOCH:-}" ] && [ -n "${SMOKE_POOL:-}" ] && [ -n "${SMOKE_VRF_SEED:-}" ]; then
    step "smoke: koios vs f2lb parity (epoch ${SMOKE_EPOCH})"
    koios_out=$(./llt --data-source koios --epoch-no "${SMOKE_EPOCH}" --pool-id-bech32 "${SMOKE_POOL}" --vrf-skey-cborhex "${SMOKE_VRF_SEED}" 2>&1 || true)
    f2lb_out=$(./llt --data-source f2lb --f2lb-url "${f2lb_url}" --epoch-no "${SMOKE_EPOCH}" --pool-id-bech32 "${SMOKE_POOL}" --vrf-skey-cborhex "${SMOKE_VRF_SEED}" 2>&1 || true)
    if [ "${koios_out}" = "${f2lb_out}" ]; then
      pass "smoke: koios and f2lb summaries are identical"
    else
      fail "smoke: koios and f2lb summaries differ"
      diff <(printf '%s\n' "${koios_out}") <(printf '%s\n' "${f2lb_out}") | head -20 || true
      rc=1
    fi
  fi
else
  step "smoke f2lb: SKIPPED (set SMOKE_F2LB=1 to run)"
fi

# --- summary ---------------------------------------------------------------
printf '\n'
if [ "${rc}" -eq 0 ]; then
  printf '\033[32mALL CHECKS PASSED\033[0m — llt built at ./llt\n'
else
  printf '\033[31mSOME CHECKS FAILED\033[0m\n'
fi
exit "${rc}"
