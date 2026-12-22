# Does the ranking predict real attacks?

Partly. It did better than sorting by severity, but it missed some attacks badly, and the test is small.

## The question

If you had used this ranking on the day before a flaw was publicly listed as attacked, would that flaw have been near the top?

## The method

1. Take every flaw in a Python package that is on the US cybersecurity agency's list of known attacks. There were 24 in December 2026.
2. For each one, go back to the day before it was listed. One flaw wasn't published by then, which leaves 23.
3. Compare it with 400 other Python flaws that were public on that day, chosen at random.
4. Rank them all with the attack likelihoods that were published on that day.

The list of known attacks isn't used in the ranking here, because that is the answer being predicted. Package usage isn't used either, because it depends on a real project. So this tests only likelihood and severity.

## The result

| Order | Middle result | In the top 10% |
| --- | --- | --- |
| **Weakest Link** | **top 5%** | **16 of 23** |
| Severity only | top 9% | 12 of 23 |
| Likelihood only | top 5% | 15 of 23 |

## Where it failed

The ranking put five attacked flaws between the top 23% and the top 49%: CVE-2026-33017, CVE-2026-55255, CVE-2025-62593, CVE-2026-64849 and CVE-2026-59822. The published likelihood for each was about 0.5% or less on the day before. Severity alone placed all five in the top 13%.

This is the main weakness of trusting likelihood. The estimate can stay low until an attack is already happening.

## Reasons for caution

- 23 flaws are few. A difference of 16 to 12 could partly be luck.
- Against likelihood alone, the ranking is only one flaw better, so this doesn't show that the bands help much.
- Being listed isn't the same as being attacked for the first time. The attacks may have started earlier, and the likelihood may already have reacted to them.
- The severity scores are today's, not those of the day.

## Run it yourself

```sh
python evaluation/ranking_test.py
```

It downloads about 40 MB. The random choices are fixed, but the public data changes, so your numbers may differ slightly.
