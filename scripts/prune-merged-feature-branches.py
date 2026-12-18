#!/usr/bin/env python3
"""Prune only explicitly allowlisted, integration-proven merged GitHub feature refs.

This runs ONLY in the post-success main-branch workflow_run job. Never use a
personal access token, untrusted PR checkout, git push --delete, or force ref
movement. All API token access is confined to this main-only Actions step.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

REPOSITORY = "GavinDu/security-agent-ios"
# Add further branches only in a reviewed PR with exact merge/tree evidence.
CANDIDATES = (
    ("feat/imported-profile-v5-binding-337", 342),
    ("chore/prune-merged-v5-binding-342", 344),
    ("feat/qr-import-compatibility-policy-327", 334),
    ("feat/qr-import-keychain-transaction-327", 335),
    ("chore/prune-merged-qr-parser-332", 333),
    ("feat/standard-wireguard-qr-parser-326", 332),
    ("fix/prune-native-first-architecture-324", 331),
    ("docs/native-first-agent-architecture", 324),
    ("fix/prune-settlement-ledger-owner-322", 323),
    ("feature/settlement-ledger-owner-check", 322),
    ("feature/fenced-peer-owner-gate", 321),
    ("feature/peer-owner-cross-process-fence-test", 320),
    ("fix/prune-pairing-camera-318", 319),
    ("feature/pairing-camera-single-code", 318),
    ("feature/rust-peer-owner-process-fence", 317),
    ("feature/enrollment-settlement-ledger-ffi", 316),
    ("feature/enrollment-settlement-stream", 315),
    ("feature/rust-enrollment-settlement-ledger", 314),
    ("feature/enrollment-settlement-receipt", 313),
    ("feature/enrollment-custodied-proof", 312),
    ("feature/enrollment-terminal-custody", 311),
    ("feature/enrollment-terminal-proof", 310),
    ("feature/enrollment-continuation-grant", 308),
    ("feature/enrollment-terminal-observation", 306),
    ("feature/rust-enrollment-continuation", 307),
    ("feature/enrollment-duplex-client", 309),
    ("feature/enrollment-fresh-preparation", 304),
    ("feature/enrollment-phase-coordinator", 303),
    ("feature/enrollment-public-callback-owner", 302),
    ("feature/enrollment-public-commit-recovery", 301),
    ("feature/enrollment-scoped-public-writer", 300),
    ("feature/enrollment-public-commit-reservation", 299),
    ("fix/enrollment-terminal-owner-recheck", 298),
    ("feature/enrollment-native-callback-owner", 297),
    ("feature/enrollment-native-dispatch", 296),
    ("feature/enrollment-baseline-custody", 295),
    ("feature/enrollment-native-activation-journal", 294),
    ("feature/mac-psk-issuer-stage", 289),
    ("test/boringtun-credential-isolation", 287),
    ("feature/enrollment-activation-intent", 293),
    ("feature/address-bound-profile-v4", 292),
    ("feature/rotation-candidate-custody", 288),
    ("feature/enrollment-attempt-abandonment", 275),
    ("feature/enrollment-durable-owner-intent", 278),
    ("feature/enrollment-claim-transaction", 279),
    ("feature/enrollment-scoped-recovery", 280),
    ("feature/psk-fresh-envelope-stage", 283),
    ("feature/enrollment-bounded-connection", 284),
    ("feature/enrollment-address-plan", 290),
    ("feature/rotation-signed-outcome", 286),
    ("feature/psk-stage-acknowledgment", 285),
    ("feature/psk-installation-attestation", 305),
    ("feature/psk-installation-evidence", 291),
    ("fix/historical-merge-tree-prune", 282),
    ("feature/enrollment-authorized-request", 277),
    ("feature/rotation-dispatch-reservation", 276),
    ("feature/bounded-freshness-response-reader", 259),
    ("feature/swift-rust-freshness-transport", 258),  # fast-forward reuse after #257 merged
    ("feature/rust-freshness-owner-gate", 253),
    ("feature/fresh-enrollment-response-codec", 252),
    ("feature/shared-enrollment-receipt-envelope", 249),
    ("feature/mac-enrollment-freshness-issuer", 251),
    ("feature/lease-bound-enrollment-receipt", 248),
    ("feature/psk-stage-recovery-gate", 261),
    ("feature/psk-confidential-envelope", 268),
    ("feature/enrollment-signing-pin", 247),  # fast-forward reuse after #245 merged
    ("feature/verified-enrollment-receipt-claim", 244),
    ("feature/swift-rust-owner-request-vectors", 243),
    ("feature/macos-peer-credential-gate", 242),
    ("feature/rust-owner-exclusive-gate", 241),
    ("feature/rust-owner-stream-boundary", 240),
    ("feature/durable-enrollment-replay", 239),
    ("feature/rust-peer-owner-contract", 238),
    ("feature/enrollment-address-receipt", 237),
    ("feature/fenced-peer-mutation-executor", 236),
    ("feature/rotation-stage-recovery", 235),
    ("feature/rotation-exact-candidate-recovery", 262),
    ("feature/rotation-durable-intent", 267),
    ("feature/rotation-startup-containment", 269),
    ("feature/credential-lifetime-exclusion", 270),
    ("feature/credential-preference-exclusion", 271),
    ("feature/enrollment-bounded-stream", 273),
    ("feature/enrollment-claim-recovery", 274),
    ("feature/credential-shutdown-barrier", 272),
    ("fix/verified-ancestry-branch-prune", 234),
    ("feature/psk-secret-staging", 232),
    ("feature/mutual-pairing-confirmation", 231),
    ("feature/required-psk-profile", 230),
    ("feature/peer-roster-readback-gate", 229),
    ("feature/psk-peer-binding", 228),
    ("feature/identity-rotation-staging", 226),
    ("feature/peer-public-inventory", 225),
    ("fix/ios-underlay-dns-host-155", 156),
    ("fix/ios-pairing-confirmation-157", 158),
    ("fix/ios-private-webkit-store-159", 160),
    ("fix/verified-branch-cleanup-161", 162),
    ("fix/ios-chat-retry-generation-163", 164),
    ("fix/ios-private-chat-native-binding-165", 166),
    ("fix/ios-public-profile-readback-169", 170),
    ("fix/ios-inner-packet-delivery-167", 168),
    ("fix/ios-startup-watchdog-171", 172),
    ("fix/ios-utun-batch-cardinality-173", 174),
    ("fix/ios-vpn-main-entrypoints-175", 176),
    ("fix/ios-utun-protocol-family-177", 178),
    ("fix/ios-chat-document-path-179", 180),
    ("fix/ios-native-profile-timeout-181", 182),
    ("fix/ios-underlay-dns-cancel-183", 184),
    ("fix/ios-boringtun-pending-drain-189", 190),
    ("fix/ios-dns-error-reasons-185", 187),
    ("fix/ios-utun-read-budget-186", 188),
    ("fix/ios-split-dns-deadline-95", 196),
    ("fix/ios-split-route-contract-95", 197),
    ("test/ios-split-device-evidence-28", 198),
    ("test/split-evidence-artifact-integrity-3", 199),
    ("fix/ios-dns-failure-diagnostics-200", 201),
    ("feat/epic-194-route-stop-transaction", 202),
    ("fix/epic-194-prune-202", 203),
    ("fix/epic-194-safe-preference-compensation", 204),
    ("fix/epic-194-prune-204", 206),
    ("fix/epic-194-interrupted-preference-recovery", 205),
    ("test/epic-194-fake-native-manager", 207),
    ("feature/vpn-lifecycle-diagnostics", 210),
    ("feature/vpn-provider-completion-guard", 212),
    ("feature/vpn-native-permission-tests", 213),
    ("feature/vpn-authenticated-path-recovery", 214),
    ("feature/vpn-provider-lifecycle-harness", 216),
    ("feature/vpn-on-demand-opt-out", 219),
    ("feature/macos-pairing-camera", 220),
    ("feature/peer-roster-transaction", 223),
    ("feature/peer-roster-journal", 224),
    ("feature/enrollment-receipt-freshness", 250),
    ("feature/freshness-owner-transaction-guard", 260),
    ("feature/freshness-journal-signer-adapter", 265),
    ("feature/freshness-owner-executor", 264),
    ("feature/freshness-native-ffi", 266),
)


def _blobs(tree: dict) -> dict[str, str]:
    return {
        item["path"]: item["sha"]
        for item in tree.get("tree", [])
        if item.get("type") == "blob"
        and isinstance(item.get("path"), str)
        and isinstance(item.get("sha"), str)
    }


def exact_ancestor(compare: object, feature_sha: str, main_sha: str) -> bool:
    """Accept only GitHub's comparison of immutable SHA pairs, not branch names."""
    if not all(isinstance(sha, str) and len(sha) == 40 and
               all(c in "0123456789abcdef" for c in sha)
               for sha in (feature_sha, main_sha)):
        return False
    if not isinstance(compare, dict):
        return False
    base = compare.get("base_commit")
    merge_base = compare.get("merge_base_commit")
    ahead, behind = compare.get("ahead_by"), compare.get("behind_by")
    status = compare.get("status")
    return (
        compare.get("url") == f"https://api.github.com/repos/{REPOSITORY}/compare/{feature_sha}...{main_sha}"
        and isinstance(base, dict) and base.get("sha") == feature_sha
        and isinstance(merge_base, dict) and merge_base.get("sha") == feature_sha
        and type(behind) is int and behind == 0
        and type(ahead) is int
        and ((feature_sha == main_sha and status == "identical" and ahead == 0)
             or (feature_sha != main_sha and status == "ahead" and ahead > 0))
    )


def _valid_sha(value: object) -> bool:
    return isinstance(value, str) and len(value) == 40 and all(c in "0123456789abcdef" for c in value)


def exact_historical_merge(pull: dict, feature_tree: dict, historical_tree: object,
                           comparison: object, main_sha: str) -> bool:
    """Only a complete identical Git tree at the reported merged commit.
    The caller fetches that tree by immutable commit SHA, not a branch.
    Partial per-file equality cannot substitute for this proof.
    """
    merge_sha = pull.get("merge_commit_sha")
    feature_sha = (pull.get("head") or {}).get("sha")
    tree_sha = feature_tree.get("sha")
    return (
        _valid_sha(merge_sha) and _valid_sha(feature_sha) and _valid_sha(main_sha)
        and _valid_sha(tree_sha)
        and feature_tree.get("truncated") is False
        and isinstance(historical_tree, dict)
        and historical_tree.get("truncated") is False
        and historical_tree.get("sha") == tree_sha
        and exact_ancestor(comparison, merge_sha, main_sha)
    )


def safe_to_delete(
    branch: str,
    pull: dict,
    branch_ref: dict,
    main_tree: dict,
    feature_tree: dict,
    changed_files: list[dict],
    open_pulls: list[dict],
    history_comparison: object = None,
    main_sha: str = "",
    historical_tree: object = None,
    historical_comparison: object = None,
) -> bool:
    """Conservative pure policy: no unmerged changes, moved ref or open PR."""
    if branch == "main" or branch not in {name for name, _ in CANDIDATES}:
        return False
    if not isinstance(pull, dict) or pull.get("state") != "closed" or not pull.get("merged_at"):
        return False
    base, head = pull.get("base") or {}, pull.get("head") or {}
    if base.get("ref") != "main" or head.get("ref") != branch:
        return False
    if (head.get("repo") or {}).get("full_name") != REPOSITORY:
        return False
    expected = head.get("sha")
    if not expected or (branch_ref.get("object") or {}).get("sha") != expected:
        return False
    if open_pulls or main_tree.get("truncated") or feature_tree.get("truncated"):
        return False
    # GitHub PR files are fetched with per_page=100. Reject an exactly-full
    # response instead of silently missing a second page.
    if not changed_files or len(changed_files) >= 100:
        return False

    history_proven = exact_ancestor(history_comparison, expected, main_sha) or exact_historical_merge(
        pull, feature_tree, historical_tree, historical_comparison, main_sha
    )
    main_blobs, feature_blobs = _blobs(main_tree), _blobs(feature_tree)
    # Never discard any entire branch-only file, even outside the PR file list.
    if not set(feature_blobs).issubset(main_blobs):
        return False
    for changed in changed_files:
        status, filename = changed.get("status"), changed.get("filename")
        if status not in ("added", "modified", "removed", "renamed") or not filename:
            return False
        paths = [filename]
        if status == "renamed":
            previous = changed.get("previous_filename")
            if not previous:
                return False
            paths.append(previous)
        for path in paths:
            # Prefer exact blob identity. Only a SHA-bound, independently
            # verified ancestor proof allows subsequent changes to that blob.
            if feature_blobs.get(path) != main_blobs.get(path) and not history_proven:
                return False
        if status == "removed" and (filename in main_blobs or filename in feature_blobs):
            return False
        if status in ("added", "modified", "renamed") and filename not in feature_blobs:
            return False
    return True


def _request(path: str, token: str, method: str = "GET"):
    request = urllib.request.Request(
        "https://api.github.com" + path,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + token,
            "User-Agent": "security-agent-ios-reviewed-branch-pruner",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        payload = response.read()
    return json.loads(payload) if payload else None


def _ref(name: str, token: str):
    url = "/repos/" + REPOSITORY + "/git/ref/heads/" + urllib.parse.quote(name, safe="/")
    try:
        return _request(url, token)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def _tree_for_commit(commit_sha: str, token: str) -> dict:
    commit = _request("/repos/" + REPOSITORY + "/git/commits/" + commit_sha, token)
    tree_sha = commit["tree"]["sha"]
    return _request("/repos/" + REPOSITORY + "/git/trees/" + tree_sha + "?recursive=1", token)


def _open_pull_requests(branch: str, token: str) -> list[dict]:
    head = urllib.parse.quote(REPOSITORY.split("/")[0] + ":" + branch, safe="")
    return _request(
        "/repos/" + REPOSITORY + "/pulls?state=open&head=" + head + "&per_page=100", token
    )


def _candidate(branch: str, number: int, main_sha: str, main_tree: dict, token: str) -> bool:
    reference = _ref(branch, token)
    if reference is None:
        print("Already absent: " + branch)
        return False
    pull = _request("/repos/" + REPOSITORY + "/pulls/" + str(number), token)
    # Avoid calling downstream APIs if branch/PR ownership or merge is wrong.
    if not (
        pull.get("state") == "closed"
        and pull.get("merged_at")
        and (pull.get("head") or {}).get("ref") == branch
        and (pull.get("base") or {}).get("ref") == "main"
        and (pull.get("head") or {}).get("sha") == reference.get("object", {}).get("sha")
    ):
        print("Not an unchanged merged PR head: " + branch)
        return False
    feature_tree = _tree_for_commit(reference["object"]["sha"], token)
    files = _request(
        "/repos/" + REPOSITORY + "/pulls/" + str(number) + "/files?per_page=100",
        token,
    )
    open_pulls = _open_pull_requests(branch, token)
    if not safe_to_delete(branch, pull, reference, main_tree, feature_tree, files, open_pulls):
        # The strict byte proof is still preferred (including squash merges).
        # For a real merge, a later reviewed main commit may legitimately
        # change a shared file. Ask GitHub about immutable commit ancestry.
        feature_sha = reference["object"]["sha"]
        comparison = _request(
            f"/repos/{REPOSITORY}/compare/{feature_sha}...{main_sha}", token
        )
        if not safe_to_delete(branch, pull, reference, main_tree, feature_tree,
                              files, open_pulls, comparison, main_sha):
            # A squash/rewrite may leave the old feature outside main ancestry.
            # Only exact complete tree equality at GitHub's historical merge
            # SHA plus that merge's ancestry can replace the current-byte proof.
            merge_sha = pull.get("merge_commit_sha")
            if not _valid_sha(merge_sha):
                print("Not proven integrated, preserving: " + branch)
                return False
            historical_tree = _tree_for_commit(merge_sha, token)
            historical_comparison = _request(
                f"/repos/{REPOSITORY}/compare/{merge_sha}...{main_sha}", token
            )
            if not safe_to_delete(branch, pull, reference, main_tree, feature_tree,
                                  files, open_pulls, comparison, main_sha,
                                  historical_tree, historical_comparison):
                print("Not proven integrated, preserving: " + branch)
                return False

    # A newer main push or an edited feature branch invalidates the proof.
    latest_main, latest_feature = _ref("main", token), _ref(branch, token)
    if (
        latest_main is None
        or latest_main["object"]["sha"] != main_sha
        or latest_feature is None
        or latest_feature["object"]["sha"] != reference["object"]["sha"]
        or _open_pull_requests(branch, token)
    ):
        print("Refs or PR state changed, preserving: " + branch)
        return False

    path = "/repos/" + REPOSITORY + "/git/refs/heads/" + urllib.parse.quote(branch, safe="/")
    _request(path, token, method="DELETE")
    if _ref(branch, token) is not None:
        raise RuntimeError("Ref deletion did not take effect: " + branch)
    print("Verified deleted merged ref: " + branch + " PR #" + str(number))
    return True


def main() -> int:
    if os.getenv("GITHUB_REPOSITORY") != REPOSITORY:
        print("Refusing to operate outside the reviewed repository")
        return 2
    token = os.getenv("GITHUB_TOKEN")
    expected_main = os.getenv("EXPECTED_MAIN_SHA")
    if not token or not expected_main or len(expected_main) != 40:
        print("Missing scoped Actions token or 40-character tested main SHA")
        return 2
    current = _ref("main", token)
    if current is None or current["object"]["sha"] != expected_main:
        print("No matching successful current main SHA; skip without deletion")
        return 0
    main_tree = _tree_for_commit(expected_main, token)
    deleted = 0
    for branch, number in CANDIDATES:
        try:
            if _candidate(branch, number, expected_main, main_tree, token):
                deleted += 1
        except urllib.error.HTTPError as error:
            print("GitHub REST permission/API error for " + branch + ": HTTP " + str(error.code))
            return 1
    print("Reviewed cleanup complete, deleted=" + str(deleted))
    return 0


if __name__ == "__main__":
    sys.exit(main())
