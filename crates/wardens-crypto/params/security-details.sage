import sys, math
sys.path.insert(0, "./lattice-estimator")
from estimator import *
from estimator.conf import red_cost_model, red_shape_model
print("DEFAULT SIS MODELS", red_cost_model, red_shape_model, flush=True)
q=2**64-2**32+1
for N in (10**6,10**7):
    for norm,bound in ((oo,2*N*127),(2,2*N*127*sqrt(4608))):
        p=SIS.Parameters(n=1280,q=q,length_bound=bound,m=4608,norm=norm)
        r=SIS.estimate.rough(p)
        print("ROUGH SIS",N,norm,{k:round(float(log(v["rop"],2)),6) for k,v in r.items()},flush=True)
RR=RealField(1200)
def bits(x): return float(-RR(x).log(2))
sigma=RR(4)
s1=sigma*(2*RR.pi()).sqrt()
s=s1/2
u=s/(RR(2).sqrt())
eta_mass=(1+2*sum((-RR.pi()*u*u*k*k).exp() for k in range(1,20)))**256-1
print("HINT", "s1",float(s1),"s",float(s),"smoothing_argument",float(u),"eps",float(eta_mass),"eps_bits",bits(eta_mass),"36eps_bits",bits(36*eta_mass),flush=True)
for N in (10**6,10**7):
    steps=(N-1)*16
    print("GLOBAL_HINT_TWO_HYBRIDS",N,"steps",steps,"error_bits",bits(2*steps*36*eta_mass),flush=True)
    for target in (100,128):
        eps=RR(2)**(-target)/(2*steps*36)
        needed=(4/RR.pi()**2*(512*(1+1/eps)).log()).sqrt()
        print("SIGMA_SUFFICIENT",N,target,float(needed),flush=True)
w=[(-RR(x*x)/32).exp() for x in range(-400,401)]
z=sum(w)
tail=sum(w[:273])+sum(w[528:])
print("TAIL_OUTSIDE_127",float(tail/z),"bits",bits(tail/z),flush=True)
weights=[math.exp(-float(x*x)/(2.0*4.0*4.0)) for x in range(-127,128)]
total=sum(weights)
scale=float(2**63)*(1.0-math.pow(2.0,-30.0))/total
counts=[int(a*scale) for a in weights]
T=sum(counts)
ideal=[(-RR(x*x)/32).exp() for x in range(-127,128)]
Z=sum(ideal)
tv=sum(abs(RR(c)/T-a/Z) for c,a in zip(counts,ideal))/2
nonzero=[x for x,c in zip(range(-127,128),counts) if c]
print("FLOAT_CDT", "total",T,"support",(min(nonzero),max(nonzero)),"tv",float(tv),"tv_bits",bits(tv),"reject_prob",float(1-RR(T)/2**63),flush=True)
for N in (10**6,10**7):
    draws=N*16*4608
    print("COEFFICIENTS",N,draws,"trunc_error_bits",bits(draws*tail/z),"float_tv_union_bits",bits(draws*tv),flush=True)
print("SINGLE_BIND_L2",float(254*sqrt(4608)),flush=True)
print("EXTRACTION_BITS",[(N,102.68-float(log(N,2)),59.98-float(log(N,2))) for N in (10**6,10**7)],flush=True)
