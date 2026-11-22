"""Intern ordered key-subtree expressions once and expose one root of the certified layout catalogue."""

from struct import pack

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path, verify_inclusion
import weighted_graft_menu as pricing
import weighted_group_dictionary as keys


def item(root):
    return TreeHash.leaf(b"ASlayout"+root)


class Catalogue:
    def __init__(self,leaves,heights):
        require(len(leaves)==len(heights),"different key and height counts")
        self.nodes=[keys.Node(1,digest) for digest in leaves]
        self.joins=[]
        self.ids=[]
        self.tiers=[]
        self.prices=()
        interned={}
        ordinal={}
        roots,self.prices=pricing.fixed_menu(heights)
        for tree in roots:
            stack=[]
            todo=[(tree,False)]
            while todo:
                node,combine=todo.pop()
                if not node.children:
                    stack.append(node.start)
                elif combine:
                    right,left=stack.pop(),stack.pop()
                    pair=left,right
                    if pair not in interned:
                        interned[pair]=len(self.nodes)
                        self.nodes.append(keys.join(self.nodes[left],self.nodes[right]))
                        self.joins.append(pair)
                    stack.append(interned[pair])
                else:
                    a,b=node.children
                    todo.extend(((node,True),(b,False),(a,False)))
            end=stack[0]
            if end not in ordinal:
                ordinal[end]=len(self.ids)
                self.ids.append(end)
            self.tiers.append(ordinal[end])
        if not leaves:
            self.ids=[(1<<32)-1]
        self.tree=Directory(TreeHash,True)
        for i in range(len(self.ids)):
            self.tree.append_leaf(item(keys.root(self.at(i))))

    def at(self,i):
        require(type(i) is int and 0<=i<len(self.ids),"unknown source layout")
        return self.nodes[self.ids[i]] if self.nodes else None

    def witness(self):
        return (pack(">I",len(self.joins))+b"".join(pack(">II",a,b) for a,b in self.joins)
                +pack(">I",len(self.ids))+b"".join(pack(">I",i) for i in self.ids))

    def opening(self,i):
        return [i,list(inclusion_path(self.tree.at(len(self.ids)),i))]


def check(root,count,opening,value):
    require(type(opening) is list and len(opening)==2 and type(opening[0]) is int and 0<=opening[0]<count
            and type(opening[1]) is list,"invalid original layout-catalogue opening")
    verify_inclusion(count,opening[0],item(value),root,tuple(opening[1]))
