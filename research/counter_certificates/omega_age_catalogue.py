"""Horizon-independent historical anchor depths using Elias omega lengths and ordered dyadic allocation."""

from functools import lru_cache

import age_biased_catalogue as age
from packed_digit_runs import require
from vindex_history import uint


def omega_length(n):
    require(type(n) is int and n>=1,'Elias omega encodes positive integers')
    length=1
    while n>1:
        length+=n.bit_length()
        n=n.bit_length()-1
    return length


def omega_mass_run(i):
    require(uint(i),'invalid certificate birth ordinal')
    n=max(1,(i+2)//3)
    return omega_length(n),3*((1<<n.bit_length())-1)+1


@lru_cache(maxsize=512)
def omega_geometry(n):
    return age.Geometry(n,mass_run=omega_mass_run)


def omega_root(leaves):
    return age.age_root(leaves,mass_run=omega_mass_run)


class OmegaCatalogue(age.AgeCatalogue):
    def __init__(self,leaves=(),*,source_size=0):
        super().__init__(leaves,source_size=source_size,mass_run=omega_mass_run)


def read(count,i,leaf,proof):
    return age.read(count,i,leaf,proof,scheme=omega_geometry)


def read_many(count,leaves,proof):
    return age.read_many(count,leaves,proof,scheme=omega_geometry)
