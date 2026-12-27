"""Optional Redis backend for multi-replica RunStore and shared policy counters."""

from __future__ import annotations

import asyncio
import builtins
import contextlib
import json
import threading
import time
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

from mcpgw.provenance.fingerprint import (
    cap_fingerprints_for_budget,
    pack_fingerprints,
    unpack_fingerprints,
)
from mcpgw.provenance.models import (
    MAX_FINGERPRINTS_PER_RUN,
    FingerprintSet,
    RunProvenance,
)

_DEFAULT_IDLE_WINDOW_S = 900.0
_DEFAULT_RUN_TTL_S = 86_400.0


class RedisLike(Protocol):
    """Minimal subset of ``redis.Redis`` synchronous commands used by mcpgw."""

    def ping(self) -> Any: ...
    def get(self, name: str) -> Any: ...
    def set(self, name: str, value: Any, ex: int | None = None) -> Any: ...
    def incr(self, name: str, amount: int = 1) -> Any: ...
    def expire(self, name: str, time: int) -> Any: ...
    def delete(self, *names: str) -> Any: ...
    def hset(
        self,
        name: str,
        key: str | None = None,
        value: Any = None,
        mapping: dict[str, Any] | None = None,
    ) -> Any: ...
    def hgetall(self, name: str) -> dict[Any, Any]: ...
    def hincrby(self, name: str, key: str, amount: int = 1) -> int: ...
    def sadd(self, name: str, *values: Any) -> int: ...
    def smembers(self, name: str) -> builtins.set[Any]: ...
    def rpush(self, name: str, *values: Any) -> int: ...
    def lrange(self, name: str, start: int, end: int) -> list[Any]: ...
    def ltrim(self, name: str, start: int, end: int) -> Any: ...
    def close(self) -> None: ...


class InMemoryRedis:
    """Thread-safe in-memory Redis test double enabling offline multi-replica tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._kv: dict[str, bytes] = {}
        self._hashes: dict[str, dict[bytes, bytes]] = {}
        self._sets: dict[str, builtins.set[bytes]] = {}
        self._lists: dict[str, list[bytes]] = {}
        self._exp: dict[str, float] = {}

    def _evict_if_expired(self, name: str) -> None:
        exp_at = self._exp.get(name)
        if exp_at is not None and time.monotonic() >= exp_at:
            self._kv.pop(name, None)
            self._hashes.pop(name, None)
            self._sets.pop(name, None)
            self._lists.pop(name, None)
            self._exp.pop(name, None)

    @staticmethod
    def _to_bytes(val: Any) -> bytes:
        if isinstance(val, bytes):
            return val
        return str(val).encode("utf-8")

    def ping(self) -> bool:
        return True

    def get(self, name: str) -> bytes | None:
        with self._lock:
            self._evict_if_expired(name)
            return self._kv.get(name)

    def set(self, name: str, value: Any, ex: int | None = None) -> bool:
        with self._lock:
            self._kv[name] = self._to_bytes(value)
            if ex is not None:
                self._exp[name] = time.monotonic() + max(1, ex)
            return True

    def incr(self, name: str, amount: int = 1) -> int:
        with self._lock:
            self._evict_if_expired(name)
            cur = int(self._kv.get(name, b"0"))
            nxt = cur + amount
            self._kv[name] = str(nxt).encode("ascii")
            return nxt

    def expire(self, name: str, time_s: int) -> bool:
        with self._lock:
            self._exp[name] = time.monotonic() + max(1, time_s)
            return True

    def delete(self, *names: str) -> int:
        removed = 0
        with self._lock:
            for name in names:
                for store in (self._kv, self._hashes, self._sets, self._lists, self._exp):
                    if name in store:
                        store.pop(name, None)
                        removed += 1
        return removed

    def hset(
        self,
        name: str,
        key: str | None = None,
        value: Any = None,
        mapping: dict[str, Any] | None = None,
    ) -> int:
        with self._lock:
            self._evict_if_expired(name)
            bucket = self._hashes.setdefault(name, {})
            added = 0
            if key is not None:
                bkey = self._to_bytes(key)
                if bkey not in bucket:
                    added += 1
                bucket[bkey] = self._to_bytes(value)
            if mapping:
                for k, v in mapping.items():
                    bkey = self._to_bytes(k)
                    if bkey not in bucket:
                        added += 1
                    bucket[bkey] = self._to_bytes(v)
            return added

    def hgetall(self, name: str) -> dict[bytes, bytes]:
        with self._lock:
            self._evict_if_expired(name)
            return dict(self._hashes.get(name, {}))

    def hincrby(self, name: str, key: str, amount: int = 1) -> int:
        with self._lock:
            self._evict_if_expired(name)
            bucket = self._hashes.setdefault(name, {})
            bkey = self._to_bytes(key)
            cur = int(bucket.get(bkey, b"0"))
            nxt = cur + amount
            bucket[bkey] = str(nxt).encode("ascii")
            return nxt

    def sadd(self, name: str, *values: Any) -> int:
        with self._lock:
            self._evict_if_expired(name)
            bucket = self._sets.setdefault(name, set())
            before = len(bucket)
            for v in values:
                bucket.add(self._to_bytes(v))
            return len(bucket) - before

    def smembers(self, name: str) -> builtins.set[bytes]:
        with self._lock:
            self._evict_if_expired(name)
            return set(self._sets.get(name, set()))

    def rpush(self, name: str, *values: Any) -> int:
        with self._lock:
            self._evict_if_expired(name)
            bucket = self._lists.setdefault(name, [])
            for v in values:
                bucket.append(self._to_bytes(v))
            return len(bucket)

    def lrange(self, name: str, start: int, end: int) -> list[bytes]:
        with self._lock:
            self._evict_if_expired(name)
            bucket = self._lists.get(name, [])
            if end == -1:
                return list(bucket[start:])
            return list(bucket[start : end + 1])

    def ltrim(self, name: str, start: int, end: int) -> bool:
        with self._lock:
            self._evict_if_expired(name)
            bucket = self._lists.get(name)
            if bucket is None:
                return True
            if end == -1:
                self._lists[name] = bucket[start:]
            else:
                self._lists[name] = bucket[start : end + 1]
            return True

    def close(self) -> None:
        return None


def _b2s(val: Any) -> str:
    return val.decode("utf-8") if isinstance(val, bytes) else str(val)


class RedisRunStore:
    """Shared Redis-backed RunStore synchronizing labels & fingerprints across replicas."""

    def __init__(
        self,
        client: RedisLike,
        *,
        key_prefix: str = "mcpgw",
        idle_window_s: float = _DEFAULT_IDLE_WINDOW_S,
        ttl_s: float = _DEFAULT_RUN_TTL_S,
        max_fingerprints_per_run: int = MAX_FINGERPRINTS_PER_RUN,
    ) -> None:
        self.client = client
        self.prefix = key_prefix.rstrip(":")
        self.idle_window_s = idle_window_s
        self.ttl_s = ttl_s
        self.max_fingerprints_per_run = max_fingerprints_per_run
        self._owns_client = False
        self._fp_lock = threading.Lock()

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def ping(self) -> None:
        self.client.ping()

    def _run_key(self, run_id: str) -> str:
        return f"{self.prefix}:run:{run_id}"

    def _labels_key(self, run_id: str) -> str:
        return f"{self.prefix}:run_labels:{run_id}"

    def _fp_key(self, run_id: str) -> str:
        return f"{self.prefix}:run_fps:{run_id}"

    def _weak_key(self, identity: str) -> str:
        return f"{self.prefix}:weak_run:{identity}"

    def _frag_key(self, run_id: str) -> str:
        return f"{self.prefix}:run_frags:{run_id}"

    def resolve_run_sync(
        self,
        identity: str,
        *,
        client_run_id: str | None = None,
        idle_window_s: float | None = None,
        ttl_s: float | None = None,
        increment_call: bool = False,
        now: float | None = None,
        forced_binding: Literal["strong", "medium", "weak", "none"] | None = None,
    ) -> tuple[str, Literal["strong", "medium", "weak"]]:
        now_s = time.time() if now is None else now
        now_iso = datetime.fromtimestamp(now_s, tz=UTC).isoformat()
        eff_idle = int(idle_window_s if idle_window_s is not None else self.idle_window_s)
        eff_ttl = int(ttl_s if ttl_s is not None else self.ttl_s)

        if client_run_id is not None and client_run_id.strip():
            run_id = client_run_id.strip()
            binding: Literal["strong", "medium", "weak"] = (
                "strong" if forced_binding == "strong" else "medium"
            )
            rk = self._run_key(run_id)
            existing = self.client.hgetall(rk)
            if not existing:
                self.client.hset(
                    rk,
                    mapping={
                        "identity": identity,
                        "binding": binding,
                        "started_at": now_iso,
                        "last_seen": now_iso,
                        "call_count": "1" if increment_call else "0",
                    },
                )
            else:
                prev_b = _b2s(existing.get(b"binding") or existing.get("binding") or binding)
                next_b = "strong" if binding == "strong" or prev_b == "strong" else prev_b
                self.client.hset(rk, mapping={"last_seen": now_iso, "binding": next_b})
                if increment_call:
                    self.client.hincrby(rk, "call_count", 1)
            self.client.expire(rk, eff_ttl)
            return run_id, binding

        wk = self._weak_key(identity)
        cur_weak = self.client.get(wk)
        if cur_weak:
            run_id = _b2s(cur_weak)
            rk = self._run_key(run_id)
            self.client.hset(rk, "last_seen", now_iso)
            if increment_call:
                self.client.hincrby(rk, "call_count", 1)
            self.client.expire(wk, max(1, eff_idle))
            self.client.expire(rk, eff_ttl)
            return run_id, "weak"

        weak_id = f"weak-{uuid.uuid4().hex[:16]}"
        rk = self._run_key(weak_id)
        self.client.set(wk, weak_id, ex=max(1, eff_idle))
        self.client.hset(
            rk,
            mapping={
                "identity": identity,
                "binding": "weak",
                "started_at": now_iso,
                "last_seen": now_iso,
                "call_count": "1" if increment_call else "0",
            },
        )
        self.client.expire(rk, eff_ttl)
        return weak_id, "weak"

    async def resolve_run(
        self,
        identity: str,
        *,
        client_run_id: str | None = None,
        idle_window_s: float | None = None,
        ttl_s: float | None = None,
        increment_call: bool = False,
        now: float | None = None,
        forced_binding: Literal["strong", "medium", "weak", "none"] | None = None,
    ) -> tuple[str, Literal["strong", "medium", "weak"]]:
        return await asyncio.to_thread(
            self.resolve_run_sync,
            identity,
            client_run_id=client_run_id,
            idle_window_s=idle_window_s,
            ttl_s=ttl_s,
            increment_call=increment_call,
            now=now,
            forced_binding=forced_binding,
        )

    def record_labels_sync(
        self,
        run_id: str,
        *,
        identity: str,
        binding: Literal["strong", "medium", "weak", "none"],
        labels: Sequence[str] | frozenset[str],
        source_server: str | None = None,
        source_tool: str | None = None,
        fingerprints: FingerprintSet | None = None,
        now: float | None = None,
    ) -> None:
        if not labels:
            return
        now_iso = datetime.fromtimestamp(time.time() if now is None else now, tz=UTC).isoformat()
        eff_ttl = int(self.ttl_s)
        rk = self._run_key(run_id)
        if not self.client.hgetall(rk):
            self.client.hset(
                rk,
                mapping={
                    "identity": identity,
                    "binding": binding,
                    "started_at": now_iso,
                    "last_seen": now_iso,
                    "call_count": "0",
                },
            )
        else:
            self.client.hset(rk, "last_seen", now_iso)
        self.client.expire(rk, eff_ttl)

        lk = self._labels_key(run_id)
        self.client.sadd(lk, *sorted(set(labels)))
        self.client.expire(lk, eff_ttl)

        if fingerprints:
            fk = self._fp_key(run_id)
            self._merge_fingerprints_atomic(fk, fingerprints, ex=eff_ttl)

    def _merge_fingerprints_atomic(
        self,
        fk: str,
        fingerprints: FingerprintSet,
        *,
        ex: int,
    ) -> None:
        """Merge packed fingerprints without losing concurrent updates across replicas."""
        pipe_factory = getattr(self.client, "pipeline", None)
        if callable(pipe_factory):
            for _ in range(8):
                pipe = pipe_factory()
                try:
                    pipe.watch(fk)
                    existing_blob = pipe.get(fk)
                    prev_fp = (
                        unpack_fingerprints(existing_blob)
                        if isinstance(existing_blob, bytes) and existing_blob
                        else FingerprintSet()
                    )
                    capped = cap_fingerprints_for_budget(
                        len(prev_fp),
                        fingerprints,
                        max_per_run=self.max_fingerprints_per_run,
                    )
                    merged = prev_fp.union(capped)
                    pipe.multi()
                    pipe.set(fk, pack_fingerprints(merged), ex=ex)
                    pipe.execute()
                    return
                except Exception as exc:
                    if type(exc).__name__ == "WatchError":
                        continue
                    raise
                finally:
                    with contextlib.suppress(Exception):
                        pipe.reset()
        with self._fp_lock:
            existing_blob = self.client.get(fk)
            prev_fp = (
                unpack_fingerprints(existing_blob)
                if isinstance(existing_blob, bytes) and existing_blob
                else FingerprintSet()
            )
            capped = cap_fingerprints_for_budget(
                len(prev_fp),
                fingerprints,
                max_per_run=self.max_fingerprints_per_run,
            )
            merged = prev_fp.union(capped)
            self.client.set(fk, pack_fingerprints(merged), ex=ex)

    async def record_labels(
        self,
        run_id: str,
        *,
        identity: str,
        binding: Literal["strong", "medium", "weak", "none"],
        labels: Sequence[str] | frozenset[str],
        source_server: str | None = None,
        source_tool: str | None = None,
        fingerprints: FingerprintSet | None = None,
        now: float | None = None,
    ) -> None:
        await asyncio.to_thread(
            self.record_labels_sync,
            run_id,
            identity=identity,
            binding=binding,
            labels=labels,
            source_server=source_server,
            source_tool=source_tool,
            fingerprints=fingerprints,
            now=now,
        )

    def get_run_provenance_sync(
        self,
        run_id: str,
        *,
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> RunProvenance | None:
        raw_run = self.client.hgetall(self._run_key(run_id))
        if not raw_run:
            return None
        parsed = {_b2s(k): _b2s(v) for k, v in raw_run.items()}
        labels = frozenset(_b2s(m) for m in self.client.smembers(self._labels_key(run_id)))
        fp_blob = self.client.get(self._fp_key(run_id))
        fp_set = (
            unpack_fingerprints(fp_blob)
            if isinstance(fp_blob, bytes) and fp_blob
            else FingerprintSet()
        )
        return RunProvenance(
            run_id=run_id,
            labels=labels,
            fingerprints=fp_set,
            call_count=int(parsed.get("call_count", "0")),
        )

    async def get_run_provenance(
        self,
        run_id: str,
        *,
        ttl_s: float | None = None,
        now: float | None = None,
    ) -> RunProvenance | None:
        return await asyncio.to_thread(
            self.get_run_provenance_sync,
            run_id,
            ttl_s=ttl_s,
            now=now,
        )

    def record_egress_fragment_sync(
        self,
        run_id: str,
        fragment_json: str,
        *,
        max_calls: int = 8,
        max_chars: int = 4096,
    ) -> None:
        if not fragment_json:
            return
        fk = self._frag_key(run_id)
        self.client.rpush(fk, fragment_json[:max_chars])
        self.client.ltrim(fk, -max(1, max_calls), -1)
        self.client.expire(fk, int(self.ttl_s))

    async def record_egress_fragment(
        self,
        run_id: str,
        fragment_json: str,
        *,
        max_calls: int = 8,
        max_chars: int = 4096,
    ) -> None:
        await asyncio.to_thread(
            self.record_egress_fragment_sync,
            run_id,
            fragment_json,
            max_calls=max_calls,
            max_chars=max_chars,
        )

    def get_egress_fragments_sync(self, run_id: str, *, max_calls: int = 8) -> list[str]:
        raw_items = self.client.lrange(self._frag_key(run_id), -max(1, max_calls), -1)
        return [_b2s(item) for item in raw_items]

    async def get_egress_fragments(self, run_id: str, *, max_calls: int = 8) -> list[str]:
        return await asyncio.to_thread(
            self.get_egress_fragments_sync,
            run_id,
            max_calls=max_calls,
        )


class RedisCounterStore:
    """Shared Redis-backed budget and loop counters synchronized across gateway replicas."""

    def __init__(self, client: RedisLike, *, key_prefix: str = "mcpgw") -> None:
        self.client = client
        self.prefix = key_prefix.rstrip(":")

    def _run_calls_key(self, scope_key: str) -> str:
        return f"{self.prefix}:cnt:run_calls:{scope_key}"

    def _tool_calls_key(self, scope_key: str, tool_key: str) -> str:
        return f"{self.prefix}:cnt:tool_calls:{scope_key}:{tool_key}"

    def _loop_key(self, scope_key: str, sig_key: str) -> str:
        return f"{self.prefix}:cnt:loop:{scope_key}:{sig_key}"

    def get_snapshot(
        self,
        *,
        scope_key: str,
        tool_key: str,
        sig_key: str,
    ) -> tuple[int, int, tuple[float, ...]]:
        """Read current distributed call count, tool count, and recent loop timestamps."""
        rc_raw = self.client.get(self._run_calls_key(scope_key))
        tc_raw = self.client.get(self._tool_calls_key(scope_key, tool_key))
        loop_raw = self.client.lrange(self._loop_key(scope_key, sig_key), -64, -1)
        rc = int(_b2s(rc_raw)) if rc_raw else 0
        tc = int(_b2s(tc_raw)) if tc_raw else 0
        ts_list = tuple(float(json.loads(_b2s(item))) for item in loop_raw)
        return rc, tc, ts_list

    def increment(
        self,
        *,
        scope_key: str,
        tool_key: str,
        sig_key: str,
        now: float,
        ttl_s: int = 86_400,
    ) -> None:
        """Increment distributed counters and append timestamp for loop tracking."""
        rk = self._run_calls_key(scope_key)
        tk = self._tool_calls_key(scope_key, tool_key)
        lk = self._loop_key(scope_key, sig_key)
        self.client.incr(rk, 1)
        self.client.expire(rk, ttl_s)
        self.client.incr(tk, 1)
        self.client.expire(tk, ttl_s)
        self.client.rpush(lk, json.dumps(now))
        self.client.ltrim(lk, -64, -1)
        self.client.expire(lk, ttl_s)


class RedisJtiRevocationStore:
    """Shared Redis-backed run-token ``jti`` revocation list for multi-replica HA."""

    def __init__(self, client: RedisLike, *, key_prefix: str = "mcpgw") -> None:
        self.client = client
        self.prefix = key_prefix.rstrip(":")

    def _key(self, jti: str) -> str:
        return f"{self.prefix}:revoked_jti:{jti}"

    def revoke(self, jti: str, *, exp: int) -> None:
        ttl = int(exp) - int(time.time())
        if ttl <= 0:
            return
        self.client.set(self._key(jti), "1", ex=ttl)

    def is_revoked(self, jti: str, *, now: float | None = None) -> bool:
        del now
        return self.client.get(self._key(jti)) is not None
