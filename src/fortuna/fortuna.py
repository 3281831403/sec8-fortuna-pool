"""Fortuna style PRNG with thirty-two entropy pools.

The generator is a SHA-256 counter mode stream keyed by a pool digest, which is
the reduced stand-in for the AES-CTR generator of the original design.  Pool
zero is mixed on every reseed; pool ``i`` is mixed only when the reseed count is
a multiple of ``2 ** i``.  Pools are cleared once their material has been used,
and no more than ``_MAX_OUTPUT`` bytes may be produced between two reseeds.
"""

from __future__ import annotations

import hashlib
import re

_POOLS = 32
_MAX_EVENT = 32
_MAX_OUTPUT = 65536
_STATE_TEXT = re.compile(
    r"^fortuna1 K=([0-9a-f]{64}) C=([0-9a-f]{32}) N=([0-9a-f]{8}) R=([0-9a-f]{8}) "
    r"P=([0-9a-f]{2048})\Z"
)


def _digest(data):
    return hashlib.sha256(data).digest()


def _check_state(state):
    if not isinstance(state, dict):
        raise ValueError("invalid state")
    key = state.get("key")
    counter = state.get("counter")
    produced = state.get("produced")
    reseed_count = state.get("reseed_count")
    pools = state.get("pools")
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError("invalid state")
    if not isinstance(counter, bytes) or len(counter) != 16:
        raise ValueError("invalid state")
    if type(produced) is not int or not (0 <= produced <= _MAX_OUTPUT):
        raise ValueError("invalid state")
    if type(reseed_count) is not int or not (1 <= reseed_count < 2 ** 32):
        raise ValueError("invalid state")
    if not isinstance(pools, list) or len(pools) != _POOLS:
        raise ValueError("invalid state")
    if any(not isinstance(pool, bytes) or len(pool) != 32 for pool in pools):
        raise ValueError("invalid state")
    return state


def initialize(seed):
    """Create a fresh state with all pools seeded from a 32 byte seed."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("invalid seed")
    seed = bytes(seed)
    if not seed:
        raise ValueError("invalid seed")
    pools = [_digest(b"fortuna-pool|" + bytes([index]) + seed) for index in range(_POOLS)]
    return {
        "key": b"\x00" * 32,
        "counter": (0).to_bytes(16, "big"),
        "produced": 0,
        "reseed_count": 1,
        "pools": pools,
    }


def add_random_event(state, source, pool, data):
    """Mix one entropy event into a single pool."""
    _check_state(state)
    if type(source) is not int or not (0 <= source <= 255):
        raise ValueError("invalid source")
    if type(pool) is not int or not (0 <= pool < _POOLS):
        raise ValueError("invalid pool")
    if not isinstance(data, (bytes, bytearray)) or not (1 <= len(data) <= _MAX_EVENT):
        raise ValueError("invalid event")
    data = bytes(data)
    pools = list(state["pools"])
    pools[pool] = _digest(pools[pool] + bytes([source, len(data)]) + data)
    mixed = dict(state)
    mixed["pools"] = pools
    return mixed


def _selected_pools(reseed_count):
    selected = [0]
    for index in range(1, _POOLS):
        if reseed_count % (2 ** index) == 0:
            selected.append(index)
    return selected


def reseed(state):
    """Mix the scheduled pools into the key and clear them."""
    _check_state(state)
    selected = _selected_pools(state["reseed_count"])
    material = b"fortuna-key|"
    for index in selected:
        material += state["pools"][index]
    key = _digest(material)
    pools = list(state["pools"])
    for index in selected:
        pools[index] = _digest(b"fortuna-cleared|" + bytes([index]) + state["pools"][index])
    reseeded = dict(state)
    reseeded["key"] = key
    reseeded["counter"] = (0).to_bytes(16, "big")
    reseeded["produced"] = 0
    reseeded["reseed_count"] = state["reseed_count"] + 1
    reseeded["pools"] = pools
    return reseeded


def generate(state, length):
    """Produce at most the per-reseed budget of output bytes."""
    _check_state(state)
    if type(length) is not int or not (1 <= length <= _MAX_OUTPUT):
        raise ValueError("invalid length")
    if state["produced"] + length > _MAX_OUTPUT:
        raise ValueError("reseed required")
    key = state["key"]
    counter = int.from_bytes(state["counter"], "big")
    output = bytearray()
    blocks = 0
    while len(output) < length:
        output.extend(_digest(key + b"fortuna-block|" + counter.to_bytes(16, "big") + blocks.to_bytes(8, "big")))
        blocks += 1
    counter += blocks
    rekeyed = _digest(key + b"fortuna-rekey|" + bytes(output[:32]))
    advanced = dict(state)
    advanced["key"] = rekeyed
    advanced["counter"] = counter.to_bytes(16, "big")
    advanced["produced"] = state["produced"] + length
    return advanced, bytes(output[:length])


def encode_state(state):
    """Render the generator state as canonical text."""
    _check_state(state)
    return "fortuna1 K=%s C=%s N=%08x R=%08x P=%s" % (
        state["key"].hex(),
        state["counter"].hex(),
        state["produced"],
        state["reseed_count"],
        b"".join(state["pools"]).hex(),
    )


def decode_state(text):
    """Parse canonical state text and reject non-canonical encodings."""
    if not isinstance(text, str):
        raise ValueError("invalid state")
    match = _STATE_TEXT.match(text)
    if match is None:
        raise ValueError("invalid state")
    key = bytes.fromhex(match.group(1))
    counter = bytes.fromhex(match.group(2))
    produced = int(match.group(3), 16)
    reseed_count = int(match.group(4), 16)
    pool_text = match.group(5)
    pools = [bytes.fromhex(pool_text[index * 64:(index + 1) * 64]) for index in range(_POOLS)]
    state = {
        "key": key,
        "counter": counter,
        "produced": produced,
        "reseed_count": reseed_count,
        "pools": pools,
    }
    _check_state(state)
    if encode_state(state) != text:
        raise ValueError("invalid state")
    return state
