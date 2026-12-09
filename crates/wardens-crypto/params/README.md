# Lattice tally parameters

Estimator: https://github.com/malb/lattice-estimator at revision 67e4e7d.
- `core_svp.py`: standalone GSA/SVP cost diagnostic for three profiles (not lattice-estimator); prints JSON.
- `core_svp-output.json`: the JSON output of that diagnostic.
- `est.sage`: rough and full LWE estimates plus SIS for d = 256/512/1024, sigma 16 and 8.
- `est-output.txt`: captured output of `est.sage`.
- `est4.sage`: full LWE estimate for d = 256, 5 rows, rank 18, at sigma 4 and 2.
- `est4-output.txt`: captured output of `est4.sage`.
- `security-details.sage`: hint-model smoothing and Gaussian tail at σ = 8.
- `security-details-output.txt`: captured output of `security-details.sage`.
- `security-exact.sage`: full-exact LWE and SIS estimates for the production profile, sigma 4 and 2.
- `security-exact-output.txt`: captured output of `security-exact.sage`.
- `sweep.sage`: parameter sweep over d, sigma, rows and samples, filtered to 128-bit hiding and binding.
- `sweep-output.txt`: captured output of that sweep (includes one overflow traceback).

Run: clone the estimator into `./lattice-estimator`, then `sage <script>`, for example in the `sagemath/sagemath` Docker image.
Production profile: sigma = 8, d = 256, 5 rows, rank 18, |r| <= 127; its hint-model hiding figure is the sigma = 4 run in `security-exact.sage`, 171.9 bits, dual_hybrid, MATZOV.