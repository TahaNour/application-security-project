# traceit-bench (owner: C)

Benchmark of the robust watermark (task C-S3.1) and reference simulation of the Tardos fingerprinting code (task C-S3.3). The design, the latest results and the targets are documented in [`../traceit-hiding/README.md`](../traceit-hiding/README.md), sections 7 and 8.

```
# Watermark campaign: 30 images x 10 keys x 9 attacks, reports in target/bench/
mvn -B -pl traceit-bench -am package -DskipTests
java -cp traceit-bench/target/classes:traceit-hiding/target/classes \
     tn.supcom.traceit.bench.BenchRunner --images 30 --keys 10 --out traceit-bench/target/bench --strict

# Same campaign on real photos (never commit them)
java -cp ... tn.supcom.traceit.bench.BenchRunner --dir ~/photos --images 30 --keys 10

# Tardos simulation (needs numpy)
python -I traceit-bench/tardos/tardos_sim.py
```

The weekly job `.github/workflows/bench.yml` runs both and uploads `bench-report`.
