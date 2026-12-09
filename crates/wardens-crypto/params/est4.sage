import sys
sys.path.insert(0, "./lattice-estimator")
from estimator import *
p = 2**64 - 2**32 + 1
d,n,m = 256,5,18
for sigma in (4, 2):
    lwe = LWE.Parameters(n=(m-n-1)*d, q=p, Xs=ND.DiscreteGaussian(sigma), Xe=ND.DiscreteGaussian(sigma), m=(n+1)*d)
    full = LWE.estimate(lwe, red_cost_model=RC.MATZOV, deny_list=["arora-gb","bkw"], jobs=8)
    print("LWE-full sigma", sigma, {k: round(float(log(v["rop"],2)),1) for k,v in full.items()}, flush=True)
