import sys
sys.path.insert(0, "./lattice-estimator")
from estimator import *
p = 2**64 - 2**32 + 1
N = 10**7
B = 511
sets = [(256,5,17),(512,3,10),(1024,2,7)]
for (d, n, m) in sets:
    for sigma in (16, 8):
        lwe = LWE.Parameters(n=(m-n-1)*d, q=p, Xs=ND.DiscreteGaussian(sigma), Xe=ND.DiscreteGaussian(sigma), m=(n+1)*d, tag=f"d{d}n{n}m{m}s{sigma}")
        r = LWE.estimate.rough(lwe)
        print("LWE-rough", d, n, m, sigma, {k: round(float(log(v["rop"],2)),1) for k,v in r.items()}, flush=True)
        if sigma == 8:
            full = LWE.estimate(lwe, red_cost_model=RC.MATZOV, deny_list=["arora-gb","bkw"], jobs=8)
            print("LWE-full", d, n, m, sigma, {k: round(float(log(v["rop"],2)),1) for k,v in full.items()}, flush=True)
    for norm, bound in (("oo", 2*N*B), ("l2", 2*N*B*sqrt(m*d))):
        sis = SIS.Parameters(n=n*d, q=p, length_bound=bound, m=m*d, norm=(oo if norm=="oo" else 2), tag=f"sis-d{d}")
        s = SIS.estimate(sis)
        print("SIS", norm, d, n, m, {k: round(float(log(v["rop"],2)),1) for k,v in s.items()}, flush=True)
