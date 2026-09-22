"""Independent small checks of the inventory and multiplicity counts."""
import unittest
import model
import screen


def explicit_inventory(root, known):
    if root.size == 1:
        value = ('leaf', root.start)
    else:
        value = tuple(explicit_inventory(x, known) for x in root.children())
    known.add(value)
    return value


class Tests(unittest.TestCase):
    def test_identity_pool_matches_explicit_all_history_trees(self):
        for levels in range(5):
            profile = model.Profile(levels)
            for mode, limit in screen.TOPOLOGIES:
                known, pool = set(), screen.Inventory()
                for n in range(1, 65):
                    root = model.root(n, profile, mode, limit)
                    explicit_inventory(root, known)
                    pool.include(root)
                    self.assertEqual(len(pool.identities), len(known))

    def test_weighted_paths_match_every_position(self):
        for levels in range(5):
            profile = model.Profile(levels)
            for mode, limit in screen.TOPOLOGIES:
                for n in range(1, 130):
                    root = model.root(n, profile, mode, limit)
                    values = [model.profile_path(root, index) for index in range(n)]
                    self.assertEqual(model.path_totals(root),
                                     (sum(x[0] for x in values), sum(x[1] for x in values)))


if __name__ == '__main__':
    unittest.main()
