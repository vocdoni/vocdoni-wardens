import sys, itertools
sys.path.insert(0, "./lattice-estimator")
from estimator import *
p = 2**64 - 2**32 + 1
N = 10**7
res = []
def bits(x): return float(log(x["rop"],2))
for d in (256, 512):
  for sigma in (4, 8, 16):
    B = 32*sigma - 1
    for n in range(2, 7):
      for m in range(n+2, n+16):
        hid = LWE.Parameters(n=(m-n-1)*d, q=p, Xs=ND.DiscreteGaussian(sigma/2), Xe=ND.DiscreteGaussian(sigma/2), m=(n+1)*d)
        rough = min(bits(v) for v in LWE.estimate.rough(hid, quiet=True).values())
        if rough < 128: continue
        s_oo = bits(SIS.estimate.rough(SIS.Parameters(n=n*d, q=p, length_bound=2*N*B, m=m*d, norm=oo), quiet=True)["lattice"])
        s_l2 = bits(SIS.estimate.rough(SIS.Parameters(n=n*d, q=p, length_bound=2*N*B*sqrt(m*d), m=m*d, norm=2), quiet=True)["lattice"])
        if min(s_oo, s_l2) < 128: continue
        pkg = n*d*8 + 6*8 + 1088
        res.append((pkg, m*d, d, sigma, B, n, m, round(rough,1), round(s_oo,1), round(s_l2,1)))
        print("OK", d, sigma, B, n, m, "pkg", pkg, "rdim", m*d, "hide", round(rough,1), "sis", round(s_oo,1), round(s_l2,1), flush=True)
        break
res.sort()
print("BEST by package:")
for r in res[:10]: print(r)
