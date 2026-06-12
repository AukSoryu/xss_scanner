"""Result deduplication helpers."""


class ResultDeduplicator:
    def __init__(self):
        self.seen = set()

    def _key(self, result):
        if isinstance(result, dict):
            if result.get("id"):
                return ("id", result["id"])
            return (
                result.get("type"),
                result.get("parameter"),
                result.get("payload"),
                result.get("url"),
                result.get("method"),
            )
        return tuple(result)

    def is_duplicate(self, result):
        key = self._key(result)

        if key in self.seen:
            return True

        self.seen.add(key)
        return False
