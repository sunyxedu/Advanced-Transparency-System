import unittest
import model
import screen


def explicit(node,known):
    key = ('leaf',node.start) if node.size == 1 else tuple(explicit(x,known) for x in node.children())
    known.add(key)
    return key


class Tests(unittest.TestCase):
    def test_inventory_and_weighted_path_counts(self):
        for radix,levels in screen.PROFILES:
            profile = model.Profile(radix,levels)
            for kind in model.KINDS:
                pool,known = screen.Inventory(),set()
                for n in range(1,65):
                    root = model.root(n,profile,kind)
                    pool.include(root)
                    explicit(root,known)
                    self.assertEqual(len(pool.identities),len(known))
                    costs = [model.profile_path(root,i) for i in range(n)]
                    self.assertEqual(model.path_totals(root),tuple(sum(x[j] for x in costs) for j in range(3)))


if __name__ == '__main__':
    unittest.main()
