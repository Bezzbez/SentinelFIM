"""Tests for src/realtime/event_queue.py, with a clock that the tests control."""

import threading

import pytest

from src.realtime.event_queue import MAX_WAIT_FACTOR, EventQueue


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def queue(clock):
    return EventQueue(debounce=1.0, max_pending=5, clock=clock)


def test_a_path_is_ready_only_after_a_quiet_period(queue, clock):
    queue.add("a", "created")
    clock.now = 0.75
    queue.add("a", "modified")
    clock.now = 1.5
    assert queue.take_ready() == []
    clock.now = 1.75
    (change,) = queue.take_ready()
    assert (change.path, change.kinds) == ("a", {"created", "modified"})
    assert len(queue) == 0


def test_a_path_that_is_never_quiet_is_inspected_anyway(queue, clock):
    ready = []
    while not ready:
        queue.add("a", "modified")
        clock.now += 0.5
        ready = queue.take_ready()
        assert clock.now <= MAX_WAIT_FACTOR
    assert clock.now == MAX_WAIT_FACTOR


def test_overflow_requests_a_complete_scan_and_frees_memory(queue):
    for number in range(6):
        queue.add(str(number), "created")
    assert len(queue) == 1
    assert queue.take_lost()
    assert not queue.take_lost()


def test_repeated_paths_do_not_overflow(queue):
    for _ in range(1000):
        queue.add("a", "modified")
    assert len(queue) == 1
    assert not queue.take_lost()


def moves(changes):
    return {c.path: (c.moved_from, c.moved_to) for c in changes}


def test_successive_moves_are_joined(queue, clock):
    queue.add_move("a", "b")
    queue.add_move("b", "c")
    clock.now = 1
    ready = moves(queue.take_ready())
    assert ready["a"] == (None, "c")
    assert ready["c"] == ("a", None)
    assert ready["b"][0] is None


def test_moving_back_is_not_a_move(queue, clock):
    queue.add_move("a", "b")
    queue.add_move("b", "a")
    clock.now = 1
    assert moves(queue.take_ready())["a"] == (None, None)


def test_overflow_during_a_move(clock):
    queue = EventQueue(debounce=1.0, max_pending=1, clock=clock)
    queue.add_move("a", "b")
    assert queue.take_lost()


def test_retries_wait_longer_each_time(queue, clock):
    queue.add("a", "modified")
    clock.now = 1
    (change,) = queue.take_ready()
    for attempt in (1, 2, 3):
        queue.retry(change)
        clock.now += 2**attempt - 0.1
        assert queue.take_ready() == []
        clock.now += 0.1
        (change,) = queue.take_ready()
        assert change.attempts == attempt


def test_retry_keeps_what_was_reported_meanwhile(queue, clock):
    queue.add("a", "created")
    clock.now = 1
    (change,) = queue.take_ready()
    queue.add_move("a", "b")
    queue.retry(change)
    clock.now = 10
    merged = next(c for c in queue.take_ready() if c.path == "a")
    assert merged.kinds == {"created", "moved"}
    assert merged.moved_to == "b"


def test_concurrent_additions_are_all_kept():
    queue = EventQueue(debounce=0.0, max_pending=100_000)
    taken = []

    def add(worker):
        for number in range(2000):
            queue.add(f"{worker}/{number}", "created")

    threads = [threading.Thread(target=add, args=(worker,)) for worker in range(4)]
    for thread in threads:
        thread.start()
    while any(thread.is_alive() for thread in threads):
        taken += queue.take_ready()
    taken += queue.take_ready()
    assert len({change.path for change in taken}) == 8000
