# Does the ranking predict real attacks?

Partly. It did better than sorting by severity, and about as well as sorting by likelihood, with less extreme misses. The test is small.

## The question

If you had used this ranking on the day before a flaw was publicly listed as attacked, would that flaw have been near the top?

## The method

1. Take every flaw in a Python package that is on the US cybersecurity agency's list of known attacks. There were 24 in December 2026.
2. For each one, go back to the day before it was listed. One flaw wasn't published by then, which leaves 23.
3. Compare it with 400 other Python flaws that were public on that day, chosen at random. Do this with five different random samples.
4. Rank them all with the attack likelihoods that were published on that day.

The list of known attacks isn't used in the ranking here, because that is the answer being predicted. Package usage isn't used either, because it depends on a real project. So this tests only likelihood and severity.

## The result

| Order | Middle result | In the top 10% | Worst miss |
| --- | --- | --- | --- |
| **Weakest Link** | **top 4% to 5%** | **14 to 16 of 23** | **top 49% to 56%** |
| Severity only | top 9% to 12% | 10 to 12 of 23 | top 53% to 59% |
| Likelihood only | top 4% to 6% | 15 of 23 | top 98% to 99% |

Each range covers the five samples.

The real gain is in the misses. Two attacked flaws had no likelihood yet on the day before. Sorting by likelihood put them near the bottom, but in the first sample this ranking kept both in the top 10%, because it treats an unknown likelihood as average and then looks at severity.

## Where it failed

In the first sample, the ranking put five attacked flaws between the top 23% and the top 49%: CVE-2026-33017, CVE-2026-55255, CVE-2025-62593, CVE-2026-64849 and CVE-2026-59822. The published likelihood for each was about 0.5% or less on the day before. Severity alone placed all five in the top 13%.

This is the main weakness of trusting likelihood. The estimate can stay low until an attack is already happening.

## Reasons for caution

- 23 flaws are few, and several are in the same packages. A difference of a few could be luck.
- Whether a project uses the package decides a lot in the real ranking, and this doesn't test it.
- Being listed isn't the same as being attacked for the first time. The attacks may have started earlier, and the likelihood may already have reacted to them.
- The severity scores are today's, not those of the day.

## Run it yourself

```sh
python evaluation/ranking_test.py
```

It downloads about 40 MB. The random choices are fixed, but the public data changes, so your numbers may differ slightly.
