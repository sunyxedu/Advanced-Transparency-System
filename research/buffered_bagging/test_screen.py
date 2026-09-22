"""Check layer accounting against fully expanded historical trees."""
import unittest
import model
import screen


def explicit(node, known):
    value = ('leaf', node.start) if node.size == 1 else tuple(explicit(x, known) for x in node.children())
    known.add(value)
    return value


class Tests(unittest.TestCase):
    def test_exact_history_and_layer_coverage(self):
        for levels in range(5):
            profile = model.Profile(levels)
            for kind in screen.KINDS:
                known, pool = set(), screen.Inventory(profile)
                for n in range(1, 65):
                    explicit(screen.root(n, profile, kind), known)
                    pool.include(n, kind)
                    row = pool.result(n, kind)
                    self.assertEqual(row['distinct_trees_in_all_history'], len(known))


if __name__ == '__main__':
    unittest.main()
