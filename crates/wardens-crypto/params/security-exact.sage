import sys
sys.path.insert(0, "./lattice-estimator")
from estimator import *
from sage.all import version
print("SAGE", version(), flush=True)
q = 2**64 - 2**32 + 1
d, rows, rank, B = 256, 5, 18, 127
for sigma in (4, 2):
    p = LWE.Parameters(n=(rank-rows-1)*d, q=q, Xs=ND.DiscreteGaussian(sigma), Xe=ND.DiscreteGaussian(sigma), m=(rows+1)*d)
    results = LWE.estimate(p, red_cost_model=RC.MATZOV, deny_list=["arora-gb", "bkw"], jobs=8)
    print("EXACT LWE", sigma, {k: round(float(log(v["rop"], 2)), 6) for k,v in results.items()}, flush=True)
    for k,v in results.items():
        print("DETAIL LWE", sigma, k, v, flush=True)
for N in (10**6, 10**7):
    for norm, bound in ((oo, 2*N*B), (2, 2*N*B*sqrt(rank*d))):
        p = SIS.Parameters(n=rows*d, q=q, length_bound=bound, m=rank*d, norm=norm)
        results = SIS.estimate(p)
        print("EXACT SIS", N, norm, "bound", float(bound), "bits", {k: round(float(log(v["rop"], 2)), 6) for k,v in results.items()}, flush=True)
        for k,v in results.items():
            print("DETAIL SIS", N, norm, k, v, flush=True)
