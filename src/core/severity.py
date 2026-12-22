"""How urgently a person should look at an event."""

from enum import StrEnum


class Severity(StrEnum):
    """Each level says what to do, so that rules can be judged against it."""

    INFO = "INFO"  # nothing to do
    LOW = "LOW"  # not confirmed, or only metadata: review when convenient
    MEDIUM = "MEDIUM"  # the files differ from the baseline: check that it was intended
    HIGH = "HIGH"  # could run code, was hidden, or FIMS was blind: check promptly
    CRITICAL = "CRITICAL"  # protection attacked or destruction likely: act now

    @property
    def rank(self) -> int:
        return list(Severity).index(self)
