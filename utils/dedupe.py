"""

"""

class ResultDeduplicator:

    def __init__(self):

        self.seen = set()

    def is_duplicate(self, result):

        key = tuple(result)

        if key in self.seen:

            return True

        self.seen.add(key)

        return False