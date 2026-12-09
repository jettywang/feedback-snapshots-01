"""Exceptions raised by the cutover-safe leaderboard."""


class LeaderboardError(Exception):
    """Base class for every leaderboard failure."""


class StoreUnavailable(LeaderboardError):
    """A write could not be durably accepted on the required stores.

    The caller's mutation was not acknowledged; retrying it is safe because the
    write path is idempotent on a client-supplied operation id.
    """


class CursorExpired(LeaderboardError):
    """The page token refers to a generation that is no longer readable.

    This is an *explicit* signal rather than a silent re-query against the new
    ordering, so a reader can restart from the first page instead of being
    shown duplicated or missing rows.
    """

    def __init__(self, token_generation: int, current_generation: int):
        self.token_generation = token_generation
        self.current_generation = current_generation
        super().__init__(
            f"cursor generation {token_generation} expired; "
            f"current generation is {current_generation}"
        )


class StaleGeneration(LeaderboardError):
    """A write reached a store that has already fenced off this generation."""
