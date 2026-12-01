"""Public contract tests for the Fortuna style pool generator."""

from __future__ import annotations

import pytest

from fortuna import (
    add_random_event,
    decode_state,
    encode_state,
    generate,
    initialize,
    reseed,
)

SEED = bytes(range(32))
KEY1 = "50c9e4b8e95c43719fc46da18f3e74f6a459dcdb26b4ca92bb9204ecb0971812"
KEY2 = "c7a176c5b1c02e1019d674975f119f65dabab6030f2dd0b32ba38d35886fee4a"
KEY3 = "dbb34e9e7f5f940e87a3ffeb450df35d35ccdca6fc3d55b940d32afbea57c321"
OUT = bytes.fromhex("d80a12b8a97293dd850ec48cb7e37843703ae3cbdfcdac40c2705cf2f57bec35")
OUT2 = bytes.fromhex(
    "16b1fe4edd009a65ab7ea1a5ba1ad65e1302eefc63b564e380788a142cb3dcbe"
    "263e98be4c2659b1efdd99fe7fb5f5470659eb5b76d01588f55de0e6c06ac1d2"
)


def _seeded():
    state = initialize(SEED)
    state = add_random_event(state, 1, 0, b"event-one")
    state = add_random_event(state, 2, 1, b"event-two")
    return state


def test_public_initial_state_and_text() -> None:
    state = initialize(SEED)
    assert state["key"] == b"\x00" * 32
    assert state["counter"] == b"\x00" * 16
    assert state["reseed_count"] == 1
    assert len(state["pools"]) == 32
    text = encode_state(state)
    assert text.startswith("fortuna1 K=" + "0" * 64 + " C=" + "0" * 32)
    assert decode_state(text) == state
    with pytest.raises(ValueError):
        initialize(b"short")


def test_public_entropy_events_and_reseed() -> None:
    state = _seeded()
    before = encode_state(state)
    state = add_random_event(state, 3, 0, b"later")
    assert encode_state(state) != before
    reseeded = reseed(state)
    assert encode_state(reseeded).startswith("fortuna1 K=")
    assert len(reseeded["key"]) == 32
    assert reseeded["key"] != state["key"]
    assert reseeded["reseed_count"] == 2
    assert reseeded["produced"] == 0
    assert decode_state(encode_state(reseeded)) == reseeded


def test_public_generate_rekeys() -> None:
    state = reseed(_seeded())
    assert encode_state(state).startswith("fortuna1 K=" + KEY1)
    advanced, data = generate(state, 32)
    assert data == OUT
    assert advanced["key"].hex() == KEY2
    assert advanced["counter"] == (1).to_bytes(16, "big")
    assert advanced["produced"] == 32
    assert decode_state(encode_state(advanced)) == advanced


def test_public_multi_block_output() -> None:
    state = reseed(reseed(_seeded()))
    assert state["key"].hex() == KEY3
    advanced, data = generate(state, 64)
    assert data == OUT2
    assert data[:32] != data[32:]
    assert advanced["counter"] == (2).to_bytes(16, "big")
    assert advanced["produced"] == 64


def test_public_output_budget_and_validation() -> None:
    state = reseed(_seeded())
    advanced, _ = generate(state, 65536)
    assert advanced["produced"] == 65536
    assert advanced["counter"] == (2048).to_bytes(16, "big")
    with pytest.raises(ValueError):
        generate(advanced, 1)
    refreshed = reseed(advanced)
    generate(refreshed, 1)
    with pytest.raises(ValueError):
        add_random_event(state, 256, 0, b"x")
    with pytest.raises(ValueError):
        add_random_event(state, 0, 32, b"x")
    with pytest.raises(ValueError):
        add_random_event(state, 0, 0, b"")