# WARDEN-Bench v2: measured results

Configuration hash: e34dc6090a7ca35624ef03f1b7f86526966e599370492bd12f49192f68f027bf

Decided: alerts with an answer. Strict: an abstention counts as wrong. `n/a`: not defined on these alerts. `not run`: no results file.

## Headline: real_alerts, test split (production SOC alerts, unseen alert types)

| Method | Alerts | F1 decided [95% interval] | F1 strict [95% interval] | Coverage | Missed attacks decided | Missed attacks strict |
| --- | --- | --- | --- | --- | --- | --- |
| novelty | 1672 of 1672 | 0.692 [0.386, 0.893] | 0.692 [0.386, 0.893] | 1.000 | 0.112 [0.089, 0.160] | 0.112 [0.089, 0.160] |
| ml | 1672 of 1672 | 0.862 [0.615, 0.983] | 0.862 [0.615, 0.983] | 1.000 | 0.005 [0.001, 0.013] | 0.005 [0.001, 0.013] |
| agents-blind | 200 of 1672 | 1.000 [1.000, 1.000] | 0.566 [0.182, 0.868] | 0.395 | 0.000 [0.000, 0.000] | 0.112 [0.037, 0.353] |
| agents-informed | 200 of 1672 | 0.969 [0.808, 1.000] | 0.556 [0.178, 0.853] | 0.410 | 0.000 [0.000, 0.000] | 0.135 [0.063, 0.353] |
| hybrid-informed | 200 of 1672 | 0.944 [0.750, 1.000] | 0.456 [0.165, 0.727] | 0.330 | 0.000 [0.000, 0.000] | 0.337 [0.118, 0.490] |
| triage | 1672 of 1672 | 0.895 [0.692, 0.982] | 0.895 [0.692, 0.982] | 1.000 | 0.041 [0.004, 0.153] | 0.041 [0.004, 0.153] |
| combined | 1672 of 1672 | 0.852 [0.590, 0.983] | 0.852 [0.590, 0.983] | 1.000 | 0.004 [0.000, 0.011] | 0.004 [0.000, 0.011] |
| always-attack | 1672 | 0.641 [0.320, 0.919] | 0.641 [0.320, 0.919] | 1.000 | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] |
| attack-type majority (dev) | 1672 | 0.793 [0.448, 0.977] | 0.793 [0.448, 0.977] | 1.000 | 0.079 [0.022, 0.257] | 0.079 [0.022, 0.257] |
| published 16-LLM average | 8322 (different split) | 0.709 (different split) | n/a | n/a | n/a | n/a |

Published average: TPR 79.71%, FPR 44.13%, F1 70.92%; different split: the dataset paper's average of 16 LLMs on all 8,322 records.

## real_alerts (test split; real-world)

1672 alerts: 789 attack, 883 benign, 52 groups.

### Scores per method

| Method | Metric | Decided [95% interval] | Strict [95% interval] | Coverage |
| --- | --- | --- | --- | --- |
| novelty | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| novelty | accuracy | 0.627 [0.384, 0.828] | 0.627 [0.384, 0.828] | 1.000 |
| novelty | balanced_accuracy | 0.641 [0.476, 0.773] | 0.641 [0.476, 0.773] | 1.000 |
| novelty | precision | 0.567 [0.248, 0.905] | 0.567 [0.248, 0.905] | 1.000 |
| novelty | recall | 0.888 [0.840, 0.911] | 0.888 [0.840, 0.911] | 1.000 |
| novelty | f1 | 0.692 [0.386, 0.893] | 0.692 [0.386, 0.893] | 1.000 |
| novelty | mcc | 0.321 [-0.092, 0.556] | 0.321 [-0.092, 0.556] | 1.000 |
| novelty | missed_attack_rate | 0.112 [0.089, 0.160] | 0.112 [0.089, 0.160] | 1.000 |
| novelty | tp | 701 | 701 | 1.000 |
| novelty | fp | 535 | 535 | 1.000 |
| novelty | fn | 88 | 88 | 1.000 |
| novelty | tn | 348 | 348 | 1.000 |
| ml | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| ml | accuracy | 0.849 [0.680, 0.976] | 0.849 [0.680, 0.976] | 1.000 |
| ml | balanced_accuracy | 0.857 [0.712, 0.973] | 0.857 [0.712, 0.973] | 1.000 |
| ml | precision | 0.760 [0.446, 0.970] | 0.760 [0.446, 0.970] | 1.000 |
| ml | recall | 0.995 [0.987, 0.999] | 0.995 [0.987, 0.999] | 1.000 |
| ml | f1 | 0.862 [0.615, 0.983] | 0.862 [0.615, 0.983] | 1.000 |
| ml | mcc | 0.734 [0.489, 0.946] | 0.734 [0.489, 0.946] | 1.000 |
| ml | missed_attack_rate | 0.005 [0.001, 0.013] | 0.005 [0.001, 0.013] | 1.000 |
| ml | tp | 785 | 785 | 1.000 |
| ml | fp | 248 | 248 | 1.000 |
| ml | fn | 4 | 4 | 1.000 |
| ml | tn | 635 | 635 | 1.000 |
| agents-blind | coverage | 0.395 [0.100, 0.767] | 0.395 [0.100, 0.767] | 0.395 |
| agents-blind | accuracy | 1.000 [1.000, 1.000] | 0.395 [0.100, 0.767] | 0.395 |
| agents-blind | balanced_accuracy | n/a | 0.444 [0.323, 0.481] | 0.395 |
| agents-blind | precision | 1.000 [1.000, 1.000] | 0.416 [0.103, 0.830] | 0.395 |
| agents-blind | recall | 1.000 [1.000, 1.000] | 0.888 [0.647, 0.963] | 0.395 |
| agents-blind | f1 | 1.000 [1.000, 1.000] | 0.566 [0.182, 0.868] | 0.395 |
| agents-blind | mcc | n/a | -0.256 [-0.540, -0.101] | 0.395 |
| agents-blind | missed_attack_rate | 0.000 [0.000, 0.000] | 0.112 [0.037, 0.353] | 0.395 |
| agents-blind | tp | 79 | 79 | 0.395 |
| agents-blind | fp | 0 | 111 | 0.395 |
| agents-blind | fn | 0 | 10 | 0.395 |
| agents-blind | tn | 0 | 0 | 0.395 |
| always-attack, on the 200 alerts of agents-blind | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 200 alerts of agents-blind | accuracy | 0.445 [0.144, 0.853] | 0.445 [0.144, 0.853] | 1.000 |
| always-attack, on the 200 alerts of agents-blind | balanced_accuracy | 0.500 [0.500, 0.500] | 0.500 [0.500, 0.500] | 1.000 |
| always-attack, on the 200 alerts of agents-blind | precision | 0.445 [0.144, 0.853] | 0.445 [0.144, 0.853] | 1.000 |
| always-attack, on the 200 alerts of agents-blind | recall | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 200 alerts of agents-blind | f1 | 0.616 [0.251, 0.921] | 0.616 [0.251, 0.921] | 1.000 |
| always-attack, on the 200 alerts of agents-blind | mcc | n/a | n/a | 1.000 |
| always-attack, on the 200 alerts of agents-blind | missed_attack_rate | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 1.000 |
| always-attack, on the 200 alerts of agents-blind | tp | 89 | 89 | 1.000 |
| always-attack, on the 200 alerts of agents-blind | fp | 111 | 111 | 1.000 |
| always-attack, on the 200 alerts of agents-blind | fn | 0 | 0 | 1.000 |
| always-attack, on the 200 alerts of agents-blind | tn | 0 | 0 | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | accuracy | 0.780 [0.443, 0.989] | 0.780 [0.443, 0.989] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | balanced_accuracy | 0.798 [0.544, 0.991] | 0.798 [0.544, 0.991] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | precision | 0.677 [0.280, 1.000] | 0.677 [0.280, 1.000] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | recall | 0.966 [0.862, 1.000] | 0.966 [0.862, 1.000] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | f1 | 0.796 [0.425, 0.991] | 0.796 [0.425, 0.991] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | mcc | 0.616 [0.136, 0.977] | 0.616 [0.136, 0.977] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | missed_attack_rate | 0.034 [0.000, 0.138] | 0.034 [0.000, 0.138] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | tp | 86 | 86 | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | fp | 41 | 41 | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | fn | 3 | 3 | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | tn | 70 | 70 | 1.000 |
| agents-informed | coverage | 0.410 [0.148, 0.744] | 0.410 [0.148, 0.744] | 0.410 |
| agents-informed | accuracy | 0.939 [0.677, 1.000] | 0.385 [0.098, 0.744] | 0.410 |
| agents-informed | balanced_accuracy | 0.500 [0.500, 0.500] | 0.433 [0.323, 0.468] | 0.410 |
| agents-informed | precision | 0.939 [0.677, 1.000] | 0.410 [0.100, 0.826] | 0.410 |
| agents-informed | recall | 1.000 [1.000, 1.000] | 0.865 [0.647, 0.937] | 0.410 |
| agents-informed | f1 | 0.969 [0.808, 1.000] | 0.556 [0.178, 0.853] | 0.410 |
| agents-informed | mcc | n/a | -0.282 [-0.540, -0.127] | 0.410 |
| agents-informed | missed_attack_rate | 0.000 [0.000, 0.000] | 0.135 [0.063, 0.353] | 0.410 |
| agents-informed | tp | 77 | 77 | 0.410 |
| agents-informed | fp | 5 | 111 | 0.410 |
| agents-informed | fn | 0 | 12 | 0.410 |
| agents-informed | tn | 0 | 0 | 0.410 |
| always-attack, on the 200 alerts of agents-informed | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 200 alerts of agents-informed | accuracy | 0.445 [0.144, 0.853] | 0.445 [0.144, 0.853] | 1.000 |
| always-attack, on the 200 alerts of agents-informed | balanced_accuracy | 0.500 [0.500, 0.500] | 0.500 [0.500, 0.500] | 1.000 |
| always-attack, on the 200 alerts of agents-informed | precision | 0.445 [0.144, 0.853] | 0.445 [0.144, 0.853] | 1.000 |
| always-attack, on the 200 alerts of agents-informed | recall | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 200 alerts of agents-informed | f1 | 0.616 [0.251, 0.921] | 0.616 [0.251, 0.921] | 1.000 |
| always-attack, on the 200 alerts of agents-informed | mcc | n/a | n/a | 1.000 |
| always-attack, on the 200 alerts of agents-informed | missed_attack_rate | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 1.000 |
| always-attack, on the 200 alerts of agents-informed | tp | 89 | 89 | 1.000 |
| always-attack, on the 200 alerts of agents-informed | fp | 111 | 111 | 1.000 |
| always-attack, on the 200 alerts of agents-informed | fn | 0 | 0 | 1.000 |
| always-attack, on the 200 alerts of agents-informed | tn | 0 | 0 | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-informed | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-informed | accuracy | 0.780 [0.443, 0.989] | 0.780 [0.443, 0.989] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-informed | balanced_accuracy | 0.798 [0.544, 0.991] | 0.798 [0.544, 0.991] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-informed | precision | 0.677 [0.280, 1.000] | 0.677 [0.280, 1.000] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-informed | recall | 0.966 [0.862, 1.000] | 0.966 [0.862, 1.000] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-informed | f1 | 0.796 [0.425, 0.991] | 0.796 [0.425, 0.991] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-informed | mcc | 0.616 [0.136, 0.977] | 0.616 [0.136, 0.977] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-informed | missed_attack_rate | 0.034 [0.000, 0.138] | 0.034 [0.000, 0.138] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-informed | tp | 86 | 86 | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-informed | fp | 41 | 41 | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-informed | fn | 3 | 3 | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-informed | tn | 70 | 70 | 1.000 |
| hybrid-informed | coverage | 0.330 [0.153, 0.574] | 0.330 [0.153, 0.574] | 0.330 |
| hybrid-informed | accuracy | 0.894 [0.600, 1.000] | 0.295 [0.090, 0.571] | 0.330 |
| hybrid-informed | balanced_accuracy | 0.500 [0.500, 0.500] | 0.331 [0.255, 0.441] | 0.330 |
| hybrid-informed | precision | 0.894 [0.600, 1.000] | 0.347 [0.096, 0.790] | 0.330 |
| hybrid-informed | recall | 1.000 [1.000, 1.000] | 0.663 [0.510, 0.882] | 0.330 |
| hybrid-informed | f1 | 0.944 [0.750, 1.000] | 0.456 [0.165, 0.727] | 0.330 |
| hybrid-informed | mcc | n/a | -0.469 [-0.634, -0.230] | 0.330 |
| hybrid-informed | missed_attack_rate | 0.000 [0.000, 0.000] | 0.337 [0.118, 0.490] | 0.330 |
| hybrid-informed | tp | 59 | 59 | 0.330 |
| hybrid-informed | fp | 7 | 111 | 0.330 |
| hybrid-informed | fn | 0 | 30 | 0.330 |
| hybrid-informed | tn | 0 | 0 | 0.330 |
| always-attack, on the 200 alerts of hybrid-informed | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | accuracy | 0.445 [0.144, 0.853] | 0.445 [0.144, 0.853] | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | balanced_accuracy | 0.500 [0.500, 0.500] | 0.500 [0.500, 0.500] | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | precision | 0.445 [0.144, 0.853] | 0.445 [0.144, 0.853] | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | recall | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | f1 | 0.616 [0.251, 0.921] | 0.616 [0.251, 0.921] | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | mcc | n/a | n/a | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | missed_attack_rate | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | tp | 89 | 89 | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | fp | 111 | 111 | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | fn | 0 | 0 | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | tn | 0 | 0 | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | accuracy | 0.780 [0.443, 0.989] | 0.780 [0.443, 0.989] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | balanced_accuracy | 0.798 [0.544, 0.991] | 0.798 [0.544, 0.991] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | precision | 0.677 [0.280, 1.000] | 0.677 [0.280, 1.000] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | recall | 0.966 [0.862, 1.000] | 0.966 [0.862, 1.000] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | f1 | 0.796 [0.425, 0.991] | 0.796 [0.425, 0.991] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | mcc | 0.616 [0.136, 0.977] | 0.616 [0.136, 0.977] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | missed_attack_rate | 0.034 [0.000, 0.138] | 0.034 [0.000, 0.138] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | tp | 86 | 86 | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | fp | 41 | 41 | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | fn | 3 | 3 | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | tn | 70 | 70 | 1.000 |
| triage | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| triage | accuracy | 0.894 [0.789, 0.975] | 0.894 [0.789, 0.975] | 1.000 |
| triage | balanced_accuracy | 0.898 [0.790, 0.976] | 0.898 [0.790, 0.976] | 1.000 |
| triage | precision | 0.839 [0.559, 0.994] | 0.839 [0.559, 0.994] | 1.000 |
| triage | recall | 0.959 [0.847, 0.996] | 0.959 [0.847, 0.996] | 1.000 |
| triage | f1 | 0.895 [0.692, 0.982] | 0.895 [0.692, 0.982] | 1.000 |
| triage | mcc | 0.796 [0.551, 0.943] | 0.796 [0.551, 0.943] | 1.000 |
| triage | missed_attack_rate | 0.041 [0.004, 0.153] | 0.041 [0.004, 0.153] | 1.000 |
| triage | tp | 757 | 757 | 1.000 |
| triage | fp | 145 | 145 | 1.000 |
| triage | fn | 32 | 32 | 1.000 |
| triage | tn | 738 | 738 | 1.000 |
| combined | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| combined | accuracy | 0.836 [0.644, 0.976] | 0.836 [0.644, 0.976] | 1.000 |
| combined | balanced_accuracy | 0.845 [0.689, 0.973] | 0.845 [0.689, 0.973] | 1.000 |
| combined | precision | 0.744 [0.418, 0.969] | 0.744 [0.418, 0.969] | 1.000 |
| combined | recall | 0.996 [0.989, 1.000] | 0.996 [0.989, 1.000] | 1.000 |
| combined | f1 | 0.852 [0.590, 0.983] | 0.852 [0.590, 0.983] | 1.000 |
| combined | mcc | 0.714 [0.451, 0.946] | 0.714 [0.451, 0.946] | 1.000 |
| combined | missed_attack_rate | 0.004 [0.000, 0.011] | 0.004 [0.000, 0.011] | 1.000 |
| combined | tp | 786 | 786 | 1.000 |
| combined | fp | 271 | 271 | 1.000 |
| combined | fn | 3 | 3 | 1.000 |
| combined | tn | 612 | 612 | 1.000 |
| always-attack | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack | accuracy | 0.472 [0.190, 0.850] | 0.472 [0.190, 0.850] | 1.000 |
| always-attack | balanced_accuracy | 0.500 [0.500, 0.500] | 0.500 [0.500, 0.500] | 1.000 |
| always-attack | precision | 0.472 [0.190, 0.850] | 0.472 [0.190, 0.850] | 1.000 |
| always-attack | recall | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack | f1 | 0.641 [0.320, 0.919] | 0.641 [0.320, 0.919] | 1.000 |
| always-attack | mcc | n/a | n/a | 1.000 |
| always-attack | missed_attack_rate | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 1.000 |
| always-attack | tp | 789 | 789 | 1.000 |
| always-attack | fp | 883 | 883 | 1.000 |
| always-attack | fn | 0 | 0 | 1.000 |
| always-attack | tn | 0 | 0 | 1.000 |
| attack-type majority (dev) | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| attack-type majority (dev) | accuracy | 0.773 [0.459, 0.971] | 0.773 [0.459, 0.971] | 1.000 |
| attack-type majority (dev) | balanced_accuracy | 0.781 [0.527, 0.976] | 0.781 [0.527, 0.976] | 1.000 |
| attack-type majority (dev) | precision | 0.696 [0.303, 1.000] | 0.696 [0.303, 1.000] | 1.000 |
| attack-type majority (dev) | recall | 0.921 [0.743, 0.978] | 0.921 [0.743, 0.978] | 1.000 |
| attack-type majority (dev) | f1 | 0.793 [0.448, 0.977] | 0.793 [0.448, 0.977] | 1.000 |
| attack-type majority (dev) | mcc | 0.580 [0.077, 0.941] | 0.580 [0.077, 0.941] | 1.000 |
| attack-type majority (dev) | missed_attack_rate | 0.079 [0.022, 0.257] | 0.079 [0.022, 0.257] | 1.000 |
| attack-type majority (dev) | tp | 727 | 727 | 1.000 |
| attack-type majority (dev) | fp | 317 | 317 | 1.000 |
| attack-type majority (dev) | fn | 62 | 62 | 1.000 |
| attack-type majority (dev) | tn | 566 | 566 | 1.000 |
| published 16-LLM average | recall | 0.797 (different split) | n/a | n/a |
| published 16-LLM average | false_positive_rate | 0.441 (different split) | n/a | n/a |
| published 16-LLM average | f1 | 0.709 (different split) | n/a | n/a |

### McNemar between methods (same alerts)

| First | Second | View | Alerts | Only first right | Only second right | p |
| --- | --- | --- | --- | --- | --- | --- |
| novelty | ml | strict | 1672 | 20 | 391 | 1.937e-90 |
| novelty | ml | decided | 1672 | 20 | 391 | 1.937e-90 |
| novelty | agents-blind | strict | 200 | 54 | 8 | 1.709e-09 |
| novelty | agents-blind | decided | 79 | 0 | 8 | 0.007812 |
| novelty | agents-informed | strict | 200 | 56 | 8 | 5.563e-10 |
| novelty | agents-informed | decided | 82 | 4 | 8 | 0.3877 |
| novelty | hybrid-informed | strict | 200 | 73 | 7 | 5.795e-15 |
| novelty | hybrid-informed | decided | 66 | 4 | 7 | 0.5488 |
| novelty | triage | strict | 1672 | 42 | 488 | 2.194e-97 |
| novelty | triage | decided | 1672 | 42 | 488 | 2.194e-97 |
| novelty | combined | strict | 1672 | 19 | 368 | 5.149e-85 |
| novelty | combined | decided | 1672 | 19 | 368 | 5.149e-85 |
| ml | agents-blind | strict | 200 | 91 | 0 | 8.078e-28 |
| ml | agents-blind | decided | 79 | 0 | 0 | 1 |
| ml | agents-informed | strict | 200 | 93 | 0 | 2.019e-28 |
| ml | agents-informed | decided | 82 | 5 | 0 | 0.0625 |
| ml | hybrid-informed | strict | 200 | 111 | 0 | 7.704e-34 |
| ml | hybrid-informed | decided | 66 | 5 | 0 | 0.0625 |
| ml | triage | strict | 1672 | 77 | 152 | 8.12e-07 |
| ml | triage | decided | 1672 | 77 | 152 | 8.12e-07 |
| ml | combined | strict | 1672 | 23 | 1 | 2.98e-06 |
| ml | combined | decided | 1672 | 23 | 1 | 2.98e-06 |
| agents-blind | agents-informed | strict | 200 | 2 | 0 | 0.5 |
| agents-blind | agents-informed | decided | 77 | 0 | 0 | 1 |
| agents-blind | hybrid-informed | strict | 200 | 22 | 2 | 3.588e-05 |
| agents-blind | hybrid-informed | decided | 57 | 0 | 0 | 1 |
| agents-blind | triage | strict | 200 | 0 | 104 | 9.861e-32 |
| agents-blind | triage | decided | 79 | 0 | 0 | 1 |
| agents-blind | combined | strict | 200 | 0 | 89 | 3.231e-27 |
| agents-blind | combined | decided | 79 | 0 | 0 | 1 |
| agents-informed | hybrid-informed | strict | 200 | 21 | 3 | 0.0002772 |
| agents-informed | hybrid-informed | decided | 61 | 0 | 0 | 1 |
| agents-informed | triage | strict | 200 | 0 | 106 | 2.465e-32 |
| agents-informed | triage | decided | 82 | 0 | 5 | 0.0625 |
| agents-informed | combined | strict | 200 | 0 | 91 | 8.078e-28 |
| agents-informed | combined | decided | 82 | 0 | 5 | 0.0625 |
| hybrid-informed | triage | strict | 200 | 0 | 124 | 9.404e-38 |
| hybrid-informed | triage | decided | 66 | 0 | 7 | 0.01562 |
| hybrid-informed | combined | strict | 200 | 0 | 109 | 3.081e-33 |
| hybrid-informed | combined | decided | 66 | 0 | 5 | 0.0625 |
| triage | combined | strict | 1672 | 151 | 54 | 8.175e-12 |
| triage | combined | decided | 1672 | 151 | 54 | 8.175e-12 |

### Recall per attack step

none

### Latency and cost

| Method | Alerts | p50 s | p95 s | Mean calls | Mean tokens | With errors |
| --- | --- | --- | --- | --- | --- | --- |
| novelty | 1672 | 0.038 | 0.038 | 0.000 | 0.000 | 0 |
| ml | 1672 | 0.007 | 0.007 | 0.000 | 0.000 | 0 |
| agents-blind | 200 | 34.215 | 53.429 | 4.975 | 13830.165 | 121 |
| agents-informed | 200 | 34.491 | 53.503 | 4.960 | 14314.285 | 118 |
| hybrid-informed | 200 | 34.502 | 53.515 | 4.960 | 14314.285 | 118 |
| triage | 1672 | 2.293 | 2.664 | 2.000 | 2098.350 | 0 |
| combined | 1672 | 2.302 | 2.673 | 2.000 | 2098.350 | 0 |

Typed facts in an `other` bucket: 12.5%

## windows (test split; not real-world)

244 alerts: 167 attack, 77 benign, 85 groups.

### Scores per method

| Method | Metric | Decided [95% interval] | Strict [95% interval] | Coverage |
| --- | --- | --- | --- | --- |
| rule | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| rule | accuracy | 0.684 [0.481, 0.914] | 0.684 [0.481, 0.914] | 1.000 |
| rule | balanced_accuracy | 0.500 [0.500, 0.500] | 0.500 [0.500, 0.500] | 1.000 |
| rule | precision | 0.684 [0.481, 0.914] | 0.684 [0.481, 0.914] | 1.000 |
| rule | recall | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| rule | f1 | 0.813 [0.650, 0.955] | 0.813 [0.650, 0.955] | 1.000 |
| rule | mcc | n/a | n/a | 1.000 |
| rule | missed_attack_rate | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 1.000 |
| rule | tp | 167 | 167 | 1.000 |
| rule | fp | 77 | 77 | 1.000 |
| rule | fn | 0 | 0 | 1.000 |
| rule | tn | 0 | 0 | 1.000 |
| novelty | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| novelty | accuracy | 0.779 [0.682, 0.874] | 0.779 [0.682, 0.874] | 1.000 |
| novelty | balanced_accuracy | 0.719 [0.617, 0.818] | 0.719 [0.617, 0.818] | 1.000 |
| novelty | precision | 0.812 [0.635, 0.971] | 0.812 [0.635, 0.971] | 1.000 |
| novelty | recall | 0.880 [0.818, 0.928] | 0.880 [0.818, 0.928] | 1.000 |
| novelty | f1 | 0.845 [0.727, 0.928] | 0.845 [0.727, 0.928] | 1.000 |
| novelty | mcc | 0.466 [0.245, 0.612] | 0.466 [0.245, 0.612] | 1.000 |
| novelty | missed_attack_rate | 0.120 [0.072, 0.182] | 0.120 [0.072, 0.182] | 1.000 |
| novelty | tp | 147 | 147 | 1.000 |
| novelty | fp | 34 | 34 | 1.000 |
| novelty | fn | 20 | 20 | 1.000 |
| novelty | tn | 43 | 43 | 1.000 |
| ml | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| ml | accuracy | 0.803 [0.725, 0.862] | 0.803 [0.725, 0.862] | 1.000 |
| ml | balanced_accuracy | 0.839 [0.777, 0.894] | 0.839 [0.777, 0.894] | 1.000 |
| ml | precision | 0.961 [0.884, 1.000] | 0.961 [0.884, 1.000] | 1.000 |
| ml | recall | 0.743 [0.655, 0.815] | 0.743 [0.655, 0.815] | 1.000 |
| ml | f1 | 0.838 [0.769, 0.888] | 0.838 [0.769, 0.888] | 1.000 |
| ml | mcc | 0.631 [0.424, 0.739] | 0.631 [0.424, 0.739] | 1.000 |
| ml | missed_attack_rate | 0.257 [0.185, 0.345] | 0.257 [0.185, 0.345] | 1.000 |
| ml | tp | 124 | 124 | 1.000 |
| ml | fp | 5 | 5 | 1.000 |
| ml | fn | 43 | 43 | 1.000 |
| ml | tn | 72 | 72 | 1.000 |
| agents-informed | coverage | 0.377 [0.303, 0.450] | 0.377 [0.303, 0.450] | 0.377 |
| agents-informed | accuracy | 0.685 [0.454, 0.950] | 0.258 [0.163, 0.373] | 0.377 |
| agents-informed | balanced_accuracy | 0.500 [0.500, 0.500] | 0.189 [0.148, 0.231] | 0.377 |
| agents-informed | precision | 0.685 [0.454, 0.950] | 0.450 [0.247, 0.804] | 0.377 |
| agents-informed | recall | 1.000 [1.000, 1.000] | 0.377 [0.295, 0.462] | 0.377 |
| agents-informed | f1 | 0.813 [0.624, 0.974] | 0.410 [0.280, 0.544] | 0.377 |
| agents-informed | mcc | n/a | -0.585 [-0.711, -0.369] | 0.377 |
| agents-informed | missed_attack_rate | 0.000 [0.000, 0.000] | 0.623 [0.538, 0.705] | 0.377 |
| agents-informed | tp | 63 | 63 | 0.377 |
| agents-informed | fp | 29 | 77 | 0.377 |
| agents-informed | fn | 0 | 104 | 0.377 |
| agents-informed | tn | 0 | 0 | 0.377 |
| hybrid-informed | coverage | 0.566 [0.401, 0.747] | 0.566 [0.401, 0.747] | 0.566 |
| hybrid-informed | accuracy | 0.957 [0.882, 1.000] | 0.541 [0.368, 0.740] | 0.566 |
| hybrid-informed | balanced_accuracy | 0.500 [0.500, 0.500] | 0.395 [0.356, 0.429] | 0.566 |
| hybrid-informed | precision | 0.957 [0.882, 1.000] | 0.632 [0.421, 0.895] | 0.566 |
| hybrid-informed | recall | 1.000 [1.000, 1.000] | 0.790 [0.712, 0.857] | 0.566 |
| hybrid-informed | f1 | 0.978 [0.937, 1.000] | 0.702 [0.538, 0.851] | 0.566 |
| hybrid-informed | mcc | n/a | -0.278 [-0.385, -0.160] | 0.566 |
| hybrid-informed | missed_attack_rate | 0.000 [0.000, 0.000] | 0.210 [0.143, 0.288] | 0.566 |
| hybrid-informed | tp | 132 | 132 | 0.566 |
| hybrid-informed | fp | 6 | 77 | 0.566 |
| hybrid-informed | fn | 0 | 35 | 0.566 |
| hybrid-informed | tn | 0 | 0 | 0.566 |
| triage | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| triage | accuracy | 0.807 [0.728, 0.867] | 0.807 [0.728, 0.867] | 1.000 |
| triage | balanced_accuracy | 0.828 [0.775, 0.873] | 0.828 [0.775, 0.873] | 1.000 |
| triage | precision | 0.935 [0.852, 0.987] | 0.935 [0.852, 0.987] | 1.000 |
| triage | recall | 0.772 [0.667, 0.861] | 0.772 [0.667, 0.861] | 1.000 |
| triage | f1 | 0.846 [0.765, 0.904] | 0.846 [0.765, 0.904] | 1.000 |
| triage | mcc | 0.615 [0.422, 0.720] | 0.615 [0.422, 0.720] | 1.000 |
| triage | missed_attack_rate | 0.228 [0.139, 0.333] | 0.228 [0.139, 0.333] | 1.000 |
| triage | tp | 129 | 129 | 1.000 |
| triage | fp | 9 | 9 | 1.000 |
| triage | fn | 38 | 38 | 1.000 |
| triage | tn | 68 | 68 | 1.000 |
| combined | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| combined | accuracy | 0.898 [0.863, 0.932] | 0.898 [0.863, 0.932] | 1.000 |
| combined | balanced_accuracy | 0.887 [0.857, 0.914] | 0.887 [0.857, 0.914] | 1.000 |
| combined | precision | 0.933 [0.850, 0.988] | 0.933 [0.850, 0.988] | 1.000 |
| combined | recall | 0.916 [0.870, 0.960] | 0.916 [0.870, 0.960] | 1.000 |
| combined | f1 | 0.924 [0.876, 0.959] | 0.924 [0.876, 0.959] | 1.000 |
| combined | mcc | 0.766 [0.623, 0.823] | 0.766 [0.623, 0.823] | 1.000 |
| combined | missed_attack_rate | 0.084 [0.040, 0.130] | 0.084 [0.040, 0.130] | 1.000 |
| combined | tp | 153 | 153 | 1.000 |
| combined | fp | 11 | 11 | 1.000 |
| combined | fn | 14 | 14 | 1.000 |
| combined | tn | 66 | 66 | 1.000 |

### McNemar between methods (same alerts)

| First | Second | View | Alerts | Only first right | Only second right | p |
| --- | --- | --- | --- | --- | --- | --- |
| rule | novelty | strict | 244 | 20 | 43 | 0.005152 |
| rule | novelty | decided | 244 | 20 | 43 | 0.005152 |
| rule | ml | strict | 244 | 43 | 72 | 0.008735 |
| rule | ml | decided | 244 | 43 | 72 | 0.008735 |
| rule | agents-informed | strict | 244 | 104 | 0 | 9.861e-32 |
| rule | agents-informed | decided | 92 | 0 | 0 | 1 |
| rule | hybrid-informed | strict | 244 | 35 | 0 | 5.821e-11 |
| rule | hybrid-informed | decided | 138 | 0 | 0 | 1 |
| rule | triage | strict | 244 | 38 | 68 | 0.004619 |
| rule | triage | decided | 244 | 38 | 68 | 0.004619 |
| rule | combined | strict | 244 | 14 | 66 | 3.137e-09 |
| rule | combined | decided | 244 | 14 | 66 | 3.137e-09 |
| novelty | ml | strict | 244 | 42 | 48 | 0.5984 |
| novelty | ml | decided | 244 | 42 | 48 | 0.5984 |
| novelty | agents-informed | strict | 244 | 134 | 7 | 1.429e-31 |
| novelty | agents-informed | decided | 92 | 20 | 7 | 0.01916 |
| novelty | hybrid-informed | strict | 244 | 73 | 15 | 2.559e-10 |
| novelty | hybrid-informed | decided | 138 | 4 | 15 | 0.01921 |
| novelty | triage | strict | 244 | 45 | 52 | 0.5426 |
| novelty | triage | decided | 244 | 45 | 52 | 0.5426 |
| novelty | combined | strict | 244 | 22 | 51 | 0.0009143 |
| novelty | combined | decided | 244 | 22 | 51 | 0.0009143 |
| ml | agents-informed | strict | 244 | 155 | 22 | 7.899e-26 |
| ml | agents-informed | decided | 92 | 28 | 22 | 0.4799 |
| ml | hybrid-informed | strict | 244 | 73 | 9 | 1.377e-13 |
| ml | hybrid-informed | decided | 138 | 1 | 9 | 0.02148 |
| ml | triage | strict | 244 | 30 | 31 | 1 |
| ml | triage | decided | 244 | 30 | 31 | 1 |
| ml | combined | strict | 244 | 6 | 29 | 0.0001168 |
| ml | combined | decided | 244 | 6 | 29 | 0.0001168 |
| agents-informed | hybrid-informed | strict | 244 | 18 | 87 | 4.946e-12 |
| agents-informed | hybrid-informed | decided | 46 | 0 | 0 | 1 |
| agents-informed | triage | strict | 244 | 18 | 152 | 1.308e-27 |
| agents-informed | triage | decided | 92 | 18 | 22 | 0.6358 |
| agents-informed | combined | strict | 244 | 9 | 165 | 2.882e-38 |
| agents-informed | combined | decided | 92 | 9 | 22 | 0.02945 |
| hybrid-informed | triage | strict | 244 | 25 | 90 | 8.369e-10 |
| hybrid-informed | triage | decided | 138 | 25 | 3 | 2.744e-05 |
| hybrid-informed | combined | strict | 244 | 1 | 88 | 2.908e-25 |
| hybrid-informed | combined | decided | 138 | 1 | 1 | 1 |
| triage | combined | strict | 244 | 2 | 24 | 1.049e-05 |
| triage | combined | decided | 244 | 2 | 24 | 1.049e-05 |

### Recall per attack step

| Step | Method | Alerts | Called attack | Called benign | Abstained | Recall decided | Recall strict | Coverage |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| AutomatedTestingTools | rule | 46 | 46 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| AutomatedTestingTools | novelty | 46 | 42 | 4 | 0 | 0.913 | 0.913 | 1.000 |
| AutomatedTestingTools | ml | 46 | 37 | 9 | 0 | 0.804 | 0.804 | 1.000 |
| AutomatedTestingTools | agents-informed | 46 | 20 | 0 | 26 | 1.000 | 0.435 | 0.435 |
| AutomatedTestingTools | hybrid-informed | 46 | 37 | 0 | 9 | 1.000 | 0.804 | 0.804 |
| AutomatedTestingTools | triage | 46 | 37 | 9 | 0 | 0.804 | 0.804 | 1.000 |
| AutomatedTestingTools | combined | 46 | 42 | 4 | 0 | 0.913 | 0.913 | 1.000 |
| Command and Control | rule | 2 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Command and Control | novelty | 2 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Command and Control | ml | 2 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Command and Control | agents-informed | 2 | 0 | 0 | 2 | n/a | 0.000 | 0.000 |
| Command and Control | hybrid-informed | 2 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Command and Control | triage | 2 | 1 | 1 | 0 | 0.500 | 0.500 | 1.000 |
| Command and Control | combined | 2 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Credential Access | rule | 29 | 29 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Credential Access | novelty | 29 | 22 | 7 | 0 | 0.759 | 0.759 | 1.000 |
| Credential Access | ml | 29 | 23 | 6 | 0 | 0.793 | 0.793 | 1.000 |
| Credential Access | agents-informed | 29 | 10 | 0 | 19 | 1.000 | 0.345 | 0.345 |
| Credential Access | hybrid-informed | 29 | 25 | 0 | 4 | 1.000 | 0.862 | 0.862 |
| Credential Access | triage | 29 | 26 | 3 | 0 | 0.897 | 0.897 | 1.000 |
| Credential Access | combined | 29 | 28 | 1 | 0 | 0.966 | 0.966 | 1.000 |
| Defense Evasion | rule | 10 | 10 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Defense Evasion | novelty | 10 | 8 | 2 | 0 | 0.800 | 0.800 | 1.000 |
| Defense Evasion | ml | 10 | 9 | 1 | 0 | 0.900 | 0.900 | 1.000 |
| Defense Evasion | agents-informed | 10 | 3 | 0 | 7 | 1.000 | 0.300 | 0.300 |
| Defense Evasion | hybrid-informed | 10 | 9 | 0 | 1 | 1.000 | 0.900 | 0.900 |
| Defense Evasion | triage | 10 | 9 | 1 | 0 | 0.900 | 0.900 | 1.000 |
| Defense Evasion | combined | 10 | 10 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Discovery | rule | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Discovery | novelty | 1 | 0 | 1 | 0 | 0.000 | 0.000 | 1.000 |
| Discovery | ml | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Discovery | agents-informed | 1 | 0 | 0 | 1 | n/a | 0.000 | 0.000 |
| Discovery | hybrid-informed | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Discovery | triage | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Discovery | combined | 1 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Execution | rule | 24 | 24 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Execution | novelty | 24 | 23 | 1 | 0 | 0.958 | 0.958 | 1.000 |
| Execution | ml | 24 | 17 | 7 | 0 | 0.708 | 0.708 | 1.000 |
| Execution | agents-informed | 24 | 14 | 0 | 10 | 1.000 | 0.583 | 0.583 |
| Execution | hybrid-informed | 24 | 19 | 0 | 5 | 1.000 | 0.792 | 0.792 |
| Execution | triage | 24 | 16 | 8 | 0 | 0.667 | 0.667 | 1.000 |
| Execution | combined | 24 | 21 | 3 | 0 | 0.875 | 0.875 | 1.000 |
| Lateral Movement | rule | 16 | 16 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Lateral Movement | novelty | 16 | 14 | 2 | 0 | 0.875 | 0.875 | 1.000 |
| Lateral Movement | ml | 16 | 9 | 7 | 0 | 0.562 | 0.562 | 1.000 |
| Lateral Movement | agents-informed | 16 | 5 | 0 | 11 | 1.000 | 0.312 | 0.312 |
| Lateral Movement | hybrid-informed | 16 | 11 | 0 | 5 | 1.000 | 0.688 | 0.688 |
| Lateral Movement | triage | 16 | 11 | 5 | 0 | 0.688 | 0.688 | 1.000 |
| Lateral Movement | combined | 16 | 14 | 2 | 0 | 0.875 | 0.875 | 1.000 |
| Persistence | rule | 19 | 19 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Persistence | novelty | 19 | 18 | 1 | 0 | 0.947 | 0.947 | 1.000 |
| Persistence | ml | 19 | 13 | 6 | 0 | 0.684 | 0.684 | 1.000 |
| Persistence | agents-informed | 19 | 6 | 0 | 13 | 1.000 | 0.316 | 0.316 |
| Persistence | hybrid-informed | 19 | 14 | 0 | 5 | 1.000 | 0.737 | 0.737 |
| Persistence | triage | 19 | 14 | 5 | 0 | 0.737 | 0.737 | 1.000 |
| Persistence | combined | 19 | 16 | 3 | 0 | 0.842 | 0.842 | 1.000 |
| Privilege Escalation | rule | 21 | 21 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Privilege Escalation | novelty | 21 | 19 | 2 | 0 | 0.905 | 0.905 | 1.000 |
| Privilege Escalation | ml | 21 | 13 | 8 | 0 | 0.619 | 0.619 | 1.000 |
| Privilege Escalation | agents-informed | 21 | 5 | 0 | 16 | 1.000 | 0.238 | 0.238 |
| Privilege Escalation | hybrid-informed | 21 | 14 | 0 | 7 | 1.000 | 0.667 | 0.667 |
| Privilege Escalation | triage | 21 | 15 | 6 | 0 | 0.714 | 0.714 | 1.000 |
| Privilege Escalation | combined | 21 | 20 | 1 | 0 | 0.952 | 0.952 | 1.000 |

### Latency and cost

| Method | Alerts | p50 s | p95 s | Mean calls | Mean tokens | With errors |
| --- | --- | --- | --- | --- | --- | --- |
| rule | 244 | 0.000 | 0.000 | 0.000 | 0.000 | 0 |
| novelty | 244 | 0.022 | 0.022 | 0.000 | 0.000 | 0 |
| ml | 244 | 0.011 | 0.011 | 0.000 | 0.000 | 0 |
| agents-informed | 244 | 39.441 | 71.276 | 4.443 | 16772.447 | 152 |
| hybrid-informed | 244 | 39.455 | 71.291 | 4.443 | 16772.447 | 152 |
| triage | 244 | 2.050 | 2.463 | 2.000 | 1655.307 | 0 |
| combined | 244 | 2.062 | 2.475 | 2.000 | 1655.307 | 0 |

Typed facts in an `other` bucket: 17.9%

## real_web (test_real split; real-world)

### Parse rates

189 files, 10751087 lines, 8926356 records, 5 malformed, 1824726 skipped, parse rate 83.0%. Files under 95%: 5.


| File | Lines | Records | Malformed | Skipped | Parse rate |
| --- | --- | --- | --- | --- | --- |
| organization-y/log/var/log/auth.log | 775150 | 298106 | 0 | 477044 | 38.5% |
| organization-y/log/var/log/auth.log.1 | 728421 | 292208 | 0 | 436213 | 40.1% |
| organization-y/log/var/log/auth.log.2.gz | 751198 | 292065 | 0 | 459133 | 38.9% |
| organization-y/log/var/log/auth.log.3.gz | 544799 | 248105 | 0 | 296694 | 45.5% |
| organization-y/log/var/log/auth.log.4.gz | 311540 | 155899 | 0 | 155641 | 50.0% |

Counts only for this suite (ARCHITECTURE 17.8).
33075 alerts: 26343 on labelled attack lines, 6732 on unlabelled activity.

### Step coverage

| Organisation | Step | Labelled lines | Covered by an alert | Alerts | Method | Escalated | Closed | To a human | No result |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| organization-x | api_call | 6 | no | 0 | rule | 0 | 0 | 0 | 0 |
| organization-x | api_call | 6 | no | 0 | ml | 0 | 0 | 0 | 0 |
| organization-x | api_call | 6 | no | 0 | agents-informed | 0 | 0 | 0 | 0 |
| organization-x | api_call | 6 | no | 0 | hybrid-informed | 0 | 0 | 0 | 0 |
| organization-x | api_call | 6 | no | 0 | triage | 0 | 0 | 0 | 0 |
| organization-x | api_call | 6 | no | 0 | combined | 0 | 0 | 0 | 0 |
| organization-x | bruteforce_login_web_attempt | 22 | no | 0 | rule | 0 | 0 | 0 | 0 |
| organization-x | bruteforce_login_web_attempt | 22 | no | 0 | ml | 0 | 0 | 0 | 0 |
| organization-x | bruteforce_login_web_attempt | 22 | no | 0 | agents-informed | 0 | 0 | 0 | 0 |
| organization-x | bruteforce_login_web_attempt | 22 | no | 0 | hybrid-informed | 0 | 0 | 0 | 0 |
| organization-x | bruteforce_login_web_attempt | 22 | no | 0 | triage | 0 | 0 | 0 | 0 |
| organization-x | bruteforce_login_web_attempt | 22 | no | 0 | combined | 0 | 0 | 0 | 0 |
| organization-x | cross_site_scripting | 16 | no | 0 | rule | 0 | 0 | 0 | 0 |
| organization-x | cross_site_scripting | 16 | no | 0 | ml | 0 | 0 | 0 | 0 |
| organization-x | cross_site_scripting | 16 | no | 0 | agents-informed | 0 | 0 | 0 | 0 |
| organization-x | cross_site_scripting | 16 | no | 0 | hybrid-informed | 0 | 0 | 0 | 0 |
| organization-x | cross_site_scripting | 16 | no | 0 | triage | 0 | 0 | 0 | 0 |
| organization-x | cross_site_scripting | 16 | no | 0 | combined | 0 | 0 | 0 | 0 |
| organization-x | dir_scan | 10849 | yes | 3 | rule | 2 | 1 | 0 | 0 |
| organization-x | dir_scan | 10849 | yes | 3 | ml | 3 | 0 | 0 | 0 |
| organization-x | dir_scan | 10849 | yes | 3 | agents-informed | 0 | 0 | 0 | 3 |
| organization-x | dir_scan | 10849 | yes | 3 | hybrid-informed | 0 | 0 | 0 | 3 |
| organization-x | dir_scan | 10849 | yes | 3 | triage | 0 | 0 | 0 | 3 |
| organization-x | dir_scan | 10849 | yes | 3 | combined | 0 | 0 | 0 | 3 |
| organization-x | dir_scan_go | 136 | yes | 2 | rule | 2 | 0 | 0 | 0 |
| organization-x | dir_scan_go | 136 | yes | 2 | ml | 2 | 0 | 0 | 0 |
| organization-x | dir_scan_go | 136 | yes | 2 | agents-informed | 0 | 0 | 0 | 2 |
| organization-x | dir_scan_go | 136 | yes | 2 | hybrid-informed | 0 | 0 | 0 | 2 |
| organization-x | dir_scan_go | 136 | yes | 2 | triage | 0 | 0 | 0 | 2 |
| organization-x | dir_scan_go | 136 | yes | 2 | combined | 0 | 0 | 0 | 2 |
| organization-x | dir_scan_python | 16 | no | 0 | rule | 0 | 0 | 0 | 0 |
| organization-x | dir_scan_python | 16 | no | 0 | ml | 0 | 0 | 0 | 0 |
| organization-x | dir_scan_python | 16 | no | 0 | agents-informed | 0 | 0 | 0 | 0 |
| organization-x | dir_scan_python | 16 | no | 0 | hybrid-informed | 0 | 0 | 0 | 0 |
| organization-x | dir_scan_python | 16 | no | 0 | triage | 0 | 0 | 0 | 0 |
| organization-x | dir_scan_python | 16 | no | 0 | combined | 0 | 0 | 0 | 0 |
| organization-x | file_inclusion | 9 | no | 0 | rule | 0 | 0 | 0 | 0 |
| organization-x | file_inclusion | 9 | no | 0 | ml | 0 | 0 | 0 | 0 |
| organization-x | file_inclusion | 9 | no | 0 | agents-informed | 0 | 0 | 0 | 0 |
| organization-x | file_inclusion | 9 | no | 0 | hybrid-informed | 0 | 0 | 0 | 0 |
| organization-x | file_inclusion | 9 | no | 0 | triage | 0 | 0 | 0 | 0 |
| organization-x | file_inclusion | 9 | no | 0 | combined | 0 | 0 | 0 | 0 |
| organization-x | path_traversal | 7 | no | 0 | rule | 0 | 0 | 0 | 0 |
| organization-x | path_traversal | 7 | no | 0 | ml | 0 | 0 | 0 | 0 |
| organization-x | path_traversal | 7 | no | 0 | agents-informed | 0 | 0 | 0 | 0 |
| organization-x | path_traversal | 7 | no | 0 | hybrid-informed | 0 | 0 | 0 | 0 |
| organization-x | path_traversal | 7 | no | 0 | triage | 0 | 0 | 0 | 0 |
| organization-x | path_traversal | 7 | no | 0 | combined | 0 | 0 | 0 | 0 |
| organization-x | rce_java | 9 | no | 0 | rule | 0 | 0 | 0 | 0 |
| organization-x | rce_java | 9 | no | 0 | ml | 0 | 0 | 0 | 0 |
| organization-x | rce_java | 9 | no | 0 | agents-informed | 0 | 0 | 0 | 0 |
| organization-x | rce_java | 9 | no | 0 | hybrid-informed | 0 | 0 | 0 | 0 |
| organization-x | rce_java | 9 | no | 0 | triage | 0 | 0 | 0 | 0 |
| organization-x | rce_java | 9 | no | 0 | combined | 0 | 0 | 0 | 0 |
| organization-x | rce_read_file | 135 | yes | 32 | rule | 31 | 1 | 0 | 0 |
| organization-x | rce_read_file | 135 | yes | 32 | ml | 32 | 0 | 0 | 0 |
| organization-x | rce_read_file | 135 | yes | 32 | agents-informed | 0 | 0 | 0 | 32 |
| organization-x | rce_read_file | 135 | yes | 32 | hybrid-informed | 0 | 0 | 0 | 32 |
| organization-x | rce_read_file | 135 | yes | 32 | triage | 0 | 0 | 0 | 32 |
| organization-x | rce_read_file | 135 | yes | 32 | combined | 0 | 0 | 0 | 32 |
| organization-x | rce_shell | 55 | yes | 7 | rule | 4 | 3 | 0 | 0 |
| organization-x | rce_shell | 55 | yes | 7 | ml | 7 | 0 | 0 | 0 |
| organization-x | rce_shell | 55 | yes | 7 | agents-informed | 0 | 0 | 0 | 7 |
| organization-x | rce_shell | 55 | yes | 7 | hybrid-informed | 0 | 0 | 0 | 7 |
| organization-x | rce_shell | 55 | yes | 7 | triage | 0 | 0 | 0 | 7 |
| organization-x | rce_shell | 55 | yes | 7 | combined | 0 | 0 | 0 | 7 |
| organization-x | rce_sysinfo | 4 | no | 0 | rule | 0 | 0 | 0 | 0 |
| organization-x | rce_sysinfo | 4 | no | 0 | ml | 0 | 0 | 0 | 0 |
| organization-x | rce_sysinfo | 4 | no | 0 | agents-informed | 0 | 0 | 0 | 0 |
| organization-x | rce_sysinfo | 4 | no | 0 | hybrid-informed | 0 | 0 | 0 | 0 |
| organization-x | rce_sysinfo | 4 | no | 0 | triage | 0 | 0 | 0 | 0 |
| organization-x | rce_sysinfo | 4 | no | 0 | combined | 0 | 0 | 0 | 0 |
| organization-x | remote_code | 98 | yes | 19 | rule | 8 | 11 | 0 | 0 |
| organization-x | remote_code | 98 | yes | 19 | ml | 17 | 0 | 2 | 0 |
| organization-x | remote_code | 98 | yes | 19 | agents-informed | 0 | 0 | 0 | 19 |
| organization-x | remote_code | 98 | yes | 19 | hybrid-informed | 0 | 0 | 0 | 19 |
| organization-x | remote_code | 98 | yes | 19 | triage | 0 | 0 | 0 | 19 |
| organization-x | remote_code | 98 | yes | 19 | combined | 0 | 0 | 0 | 19 |
| organization-x | shell_execution | 8 | no | 0 | rule | 0 | 0 | 0 | 0 |
| organization-x | shell_execution | 8 | no | 0 | ml | 0 | 0 | 0 | 0 |
| organization-x | shell_execution | 8 | no | 0 | agents-informed | 0 | 0 | 0 | 0 |
| organization-x | shell_execution | 8 | no | 0 | hybrid-informed | 0 | 0 | 0 | 0 |
| organization-x | shell_execution | 8 | no | 0 | triage | 0 | 0 | 0 | 0 |
| organization-x | shell_execution | 8 | no | 0 | combined | 0 | 0 | 0 | 0 |
| organization-x | sql_injection_attempt | 176 | yes | 34 | rule | 13 | 21 | 0 | 0 |
| organization-x | sql_injection_attempt | 176 | yes | 34 | ml | 34 | 0 | 0 | 0 |
| organization-x | sql_injection_attempt | 176 | yes | 34 | agents-informed | 0 | 0 | 0 | 34 |
| organization-x | sql_injection_attempt | 176 | yes | 34 | hybrid-informed | 0 | 0 | 0 | 34 |
| organization-x | sql_injection_attempt | 176 | yes | 34 | triage | 0 | 0 | 0 | 34 |
| organization-x | sql_injection_attempt | 176 | yes | 34 | combined | 0 | 0 | 0 | 34 |
| organization-y | add_vhost_1 | 1 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| organization-y | add_vhost_1 | 1 | yes | 1 | ml | 0 | 0 | 1 | 0 |
| organization-y | add_vhost_1 | 1 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| organization-y | add_vhost_1 | 1 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| organization-y | add_vhost_1 | 1 | yes | 1 | triage | 0 | 1 | 0 | 0 |
| organization-y | add_vhost_1 | 1 | yes | 1 | combined | 0 | 1 | 0 | 0 |
| organization-y | add_vhost_2 | 2 | yes | 2 | rule | 2 | 0 | 0 | 0 |
| organization-y | add_vhost_2 | 2 | yes | 2 | ml | 0 | 0 | 2 | 0 |
| organization-y | add_vhost_2 | 2 | yes | 2 | agents-informed | 0 | 0 | 2 | 0 |
| organization-y | add_vhost_2 | 2 | yes | 2 | hybrid-informed | 0 | 0 | 2 | 0 |
| organization-y | add_vhost_2 | 2 | yes | 2 | triage | 1 | 1 | 0 | 0 |
| organization-y | add_vhost_2 | 2 | yes | 2 | combined | 1 | 1 | 0 | 0 |
| organization-y | bruteforce_login_server_attempt | 979069 | yes | 7522 | rule | 7522 | 0 | 0 | 0 |
| organization-y | bruteforce_login_server_attempt | 979069 | yes | 7522 | ml | 0 | 0 | 7522 | 0 |
| organization-y | bruteforce_login_server_attempt | 979069 | yes | 7522 | agents-informed | 0 | 0 | 62 | 7460 |
| organization-y | bruteforce_login_server_attempt | 979069 | yes | 7522 | hybrid-informed | 0 | 0 | 62 | 7460 |
| organization-y | bruteforce_login_server_attempt | 979069 | yes | 7522 | triage | 62 | 0 | 0 | 7460 |
| organization-y | bruteforce_login_server_attempt | 979069 | yes | 7522 | combined | 62 | 0 | 0 | 7460 |
| organization-y | bruteforce_login_web | 4577209 | yes | 17895 | rule | 17895 | 0 | 0 | 0 |
| organization-y | bruteforce_login_web | 4577209 | yes | 17895 | ml | 7601 | 10294 | 0 | 0 |
| organization-y | bruteforce_login_web | 4577209 | yes | 17895 | agents-informed | 6 | 0 | 160 | 17729 |
| organization-y | bruteforce_login_web | 4577209 | yes | 17895 | hybrid-informed | 2 | 0 | 164 | 17729 |
| organization-y | bruteforce_login_web | 4577209 | yes | 17895 | triage | 144 | 22 | 0 | 17729 |
| organization-y | bruteforce_login_web | 4577209 | yes | 17895 | combined | 113 | 53 | 0 | 17729 |
| organization-y | change_ownership_1 | 1 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| organization-y | change_ownership_1 | 1 | yes | 1 | ml | 0 | 0 | 1 | 0 |
| organization-y | change_ownership_1 | 1 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| organization-y | change_ownership_1 | 1 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| organization-y | change_ownership_1 | 1 | yes | 1 | triage | 0 | 1 | 0 | 0 |
| organization-y | change_ownership_1 | 1 | yes | 1 | combined | 0 | 1 | 0 | 0 |
| organization-y | change_ownership_2 | 1 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| organization-y | change_ownership_2 | 1 | yes | 1 | ml | 0 | 0 | 1 | 0 |
| organization-y | change_ownership_2 | 1 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| organization-y | change_ownership_2 | 1 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| organization-y | change_ownership_2 | 1 | yes | 1 | triage | 0 | 1 | 0 | 0 |
| organization-y | change_ownership_2 | 1 | yes | 1 | combined | 0 | 1 | 0 | 0 |
| organization-y | change_permissions_1 | 1 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| organization-y | change_permissions_1 | 1 | yes | 1 | ml | 0 | 0 | 1 | 0 |
| organization-y | change_permissions_1 | 1 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| organization-y | change_permissions_1 | 1 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| organization-y | change_permissions_1 | 1 | yes | 1 | triage | 0 | 1 | 0 | 0 |
| organization-y | change_permissions_1 | 1 | yes | 1 | combined | 0 | 1 | 0 | 0 |
| organization-y | change_permissions_2 | 1 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| organization-y | change_permissions_2 | 1 | yes | 1 | ml | 0 | 0 | 1 | 0 |
| organization-y | change_permissions_2 | 1 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| organization-y | change_permissions_2 | 1 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| organization-y | change_permissions_2 | 1 | yes | 1 | triage | 0 | 1 | 0 | 0 |
| organization-y | change_permissions_2 | 1 | yes | 1 | combined | 0 | 1 | 0 | 0 |
| organization-y | cyberpanel_login_attempt | 359 | no | 0 | rule | 0 | 0 | 0 | 0 |
| organization-y | cyberpanel_login_attempt | 359 | no | 0 | ml | 0 | 0 | 0 | 0 |
| organization-y | cyberpanel_login_attempt | 359 | no | 0 | agents-informed | 0 | 0 | 0 | 0 |
| organization-y | cyberpanel_login_attempt | 359 | no | 0 | hybrid-informed | 0 | 0 | 0 | 0 |
| organization-y | cyberpanel_login_attempt | 359 | no | 0 | triage | 0 | 0 | 0 | 0 |
| organization-y | cyberpanel_login_attempt | 359 | no | 0 | combined | 0 | 0 | 0 | 0 |
| organization-y | cyberpanel_login_success | 1422 | no | 0 | rule | 0 | 0 | 0 | 0 |
| organization-y | cyberpanel_login_success | 1422 | no | 0 | ml | 0 | 0 | 0 | 0 |
| organization-y | cyberpanel_login_success | 1422 | no | 0 | agents-informed | 0 | 0 | 0 | 0 |
| organization-y | cyberpanel_login_success | 1422 | no | 0 | hybrid-informed | 0 | 0 | 0 | 0 |
| organization-y | cyberpanel_login_success | 1422 | no | 0 | triage | 0 | 0 | 0 | 0 |
| organization-y | cyberpanel_login_success | 1422 | no | 0 | combined | 0 | 0 | 0 | 0 |
| organization-y | delete_vhost_1 | 1 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| organization-y | delete_vhost_1 | 1 | yes | 1 | ml | 0 | 0 | 1 | 0 |
| organization-y | delete_vhost_1 | 1 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| organization-y | delete_vhost_1 | 1 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| organization-y | delete_vhost_1 | 1 | yes | 1 | triage | 0 | 1 | 0 | 0 |
| organization-y | delete_vhost_1 | 1 | yes | 1 | combined | 0 | 1 | 0 | 0 |
| organization-y | delete_vhost_2 | 1 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| organization-y | delete_vhost_2 | 1 | yes | 1 | ml | 0 | 0 | 1 | 0 |
| organization-y | delete_vhost_2 | 1 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| organization-y | delete_vhost_2 | 1 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| organization-y | delete_vhost_2 | 1 | yes | 1 | triage | 1 | 0 | 0 | 0 |
| organization-y | delete_vhost_2 | 1 | yes | 1 | combined | 1 | 0 | 0 | 0 |
| organization-y | dir_scan | 275658 | yes | 643 | rule | 596 | 47 | 0 | 0 |
| organization-y | dir_scan | 275658 | yes | 643 | ml | 635 | 1 | 7 | 0 |
| organization-y | dir_scan | 275658 | yes | 643 | agents-informed | 2 | 0 | 4 | 637 |
| organization-y | dir_scan | 275658 | yes | 643 | hybrid-informed | 6 | 0 | 0 | 637 |
| organization-y | dir_scan | 275658 | yes | 643 | triage | 0 | 6 | 0 | 637 |
| organization-y | dir_scan | 275658 | yes | 643 | combined | 6 | 0 | 0 | 637 |
| organization-y | file_inclusion | 1711 | yes | 213 | rule | 212 | 1 | 0 | 0 |
| organization-y | file_inclusion | 1711 | yes | 213 | ml | 212 | 1 | 0 | 0 |
| organization-y | file_inclusion | 1711 | yes | 213 | agents-informed | 0 | 0 | 3 | 210 |
| organization-y | file_inclusion | 1711 | yes | 213 | hybrid-informed | 2 | 0 | 1 | 210 |
| organization-y | file_inclusion | 1711 | yes | 213 | triage | 0 | 3 | 0 | 210 |
| organization-y | file_inclusion | 1711 | yes | 213 | combined | 3 | 0 | 0 | 210 |
| organization-y | make_directory_1 | 1 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| organization-y | make_directory_1 | 1 | yes | 1 | ml | 0 | 0 | 1 | 0 |
| organization-y | make_directory_1 | 1 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| organization-y | make_directory_1 | 1 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| organization-y | make_directory_1 | 1 | yes | 1 | triage | 0 | 1 | 0 | 0 |
| organization-y | make_directory_1 | 1 | yes | 1 | combined | 0 | 1 | 0 | 0 |
| organization-y | make_directory_2 | 1 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| organization-y | make_directory_2 | 1 | yes | 1 | ml | 0 | 0 | 1 | 0 |
| organization-y | make_directory_2 | 1 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| organization-y | make_directory_2 | 1 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| organization-y | make_directory_2 | 1 | yes | 1 | triage | 0 | 1 | 0 | 0 |
| organization-y | make_directory_2 | 1 | yes | 1 | combined | 0 | 1 | 0 | 0 |
| organization-y | make_files_1 | 1 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| organization-y | make_files_1 | 1 | yes | 1 | ml | 0 | 0 | 1 | 0 |
| organization-y | make_files_1 | 1 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| organization-y | make_files_1 | 1 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| organization-y | make_files_1 | 1 | yes | 1 | triage | 0 | 1 | 0 | 0 |
| organization-y | make_files_1 | 1 | yes | 1 | combined | 0 | 1 | 0 | 0 |
| organization-y | make_files_2 | 1 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| organization-y | make_files_2 | 1 | yes | 1 | ml | 0 | 0 | 1 | 0 |
| organization-y | make_files_2 | 1 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| organization-y | make_files_2 | 1 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| organization-y | make_files_2 | 1 | yes | 1 | triage | 0 | 1 | 0 | 0 |
| organization-y | make_files_2 | 1 | yes | 1 | combined | 0 | 1 | 0 | 0 |

### Benign load

Alerts raised: 6732.

| Method | Raised | Escalated | Closed | To a human | No result |
| --- | --- | --- | --- | --- | --- |
| rule | 6732 | 6150 | 582 | 0 | 0 |
| ml | 6732 | 5791 | 940 | 1 | 0 |
| agents-informed | 6732 | 8 | 0 | 55 | 6669 |
| hybrid-informed | 6732 | 24 | 0 | 39 | 6669 |
| triage | 6732 | 40 | 23 | 0 | 6669 |
| combined | 6732 | 55 | 8 | 0 | 6669 |

### Alerts per day

| Day | Method | Escalated | Closed | To a human |
| --- | --- | --- | --- | --- |
| 2023-12-15 | rule | 0 | 6 | 0 |
| 2023-12-15 | ml | 0 | 6 | 0 |
| 2023-12-15 | agents-informed | 0 | 0 | 1 |
| 2023-12-15 | hybrid-informed | 0 | 0 | 1 |
| 2023-12-15 | triage | 0 | 1 | 0 |
| 2023-12-15 | combined | 0 | 1 | 0 |
| 2023-12-16 | rule | 0 | 3 | 0 |
| 2023-12-16 | ml | 0 | 3 | 0 |
| 2023-12-17 | rule | 0 | 2 | 0 |
| 2023-12-17 | ml | 0 | 2 | 0 |
| 2023-12-21 | rule | 0 | 1 | 0 |
| 2023-12-21 | ml | 1 | 0 | 0 |
| 2023-12-22 | rule | 0 | 7 | 0 |
| 2023-12-22 | ml | 0 | 7 | 0 |
| 2023-12-22 | agents-informed | 0 | 0 | 1 |
| 2023-12-22 | hybrid-informed | 0 | 0 | 1 |
| 2023-12-22 | triage | 1 | 0 | 0 |
| 2023-12-22 | combined | 0 | 1 | 0 |
| 2023-12-24 | rule | 0 | 3 | 0 |
| 2023-12-24 | ml | 0 | 3 | 0 |
| 2023-12-25 | rule | 0 | 8 | 0 |
| 2023-12-25 | ml | 0 | 8 | 0 |
| 2023-12-27 | rule | 0 | 4 | 0 |
| 2023-12-27 | ml | 0 | 4 | 0 |
| 2023-12-28 | rule | 0 | 4 | 0 |
| 2023-12-28 | ml | 0 | 4 | 0 |
| 2024-01-03 | rule | 0 | 4 | 0 |
| 2024-01-03 | ml | 0 | 4 | 0 |
| 2024-01-08 | rule | 0 | 3 | 0 |
| 2024-01-08 | ml | 0 | 3 | 0 |
| 2024-01-09 | rule | 0 | 6 | 0 |
| 2024-01-09 | ml | 0 | 6 | 0 |
| 2024-01-24 | rule | 0 | 7 | 0 |
| 2024-01-24 | ml | 0 | 7 | 0 |
| 2024-01-25 | rule | 0 | 1 | 0 |
| 2024-01-25 | ml | 0 | 1 | 0 |
| 2024-01-27 | rule | 1 | 0 | 0 |
| 2024-01-27 | ml | 1 | 0 | 0 |
| 2024-02-02 | rule | 0 | 1 | 0 |
| 2024-02-02 | ml | 1 | 0 | 0 |
| 2024-02-04 | rule | 0 | 1 | 0 |
| 2024-02-04 | ml | 1 | 0 | 0 |
| 2024-02-24 | rule | 0 | 1 | 0 |
| 2024-02-24 | ml | 1 | 0 | 0 |
| 2024-02-25 | rule | 2 | 0 | 0 |
| 2024-02-25 | ml | 2 | 0 | 0 |
| 2024-03-01 | rule | 0 | 1 | 0 |
| 2024-03-01 | ml | 1 | 0 | 0 |
| 2024-03-04 | rule | 0 | 1 | 0 |
| 2024-03-04 | ml | 1 | 0 | 0 |
| 2024-03-10 | rule | 0 | 1 | 0 |
| 2024-03-10 | ml | 1 | 0 | 0 |
| 2024-03-18 | rule | 0 | 1 | 0 |
| 2024-03-18 | ml | 0 | 1 | 0 |
| 2024-04-16 | rule | 0 | 7 | 0 |
| 2024-04-16 | ml | 0 | 7 | 0 |
| 2024-05-07 | rule | 0 | 1 | 0 |
| 2024-05-07 | ml | 1 | 0 | 0 |
| 2024-05-14 | rule | 0 | 11 | 0 |
| 2024-05-14 | ml | 0 | 11 | 0 |
| 2024-06-02 | rule | 0 | 1 | 0 |
| 2024-06-02 | ml | 0 | 1 | 0 |
| 2024-07-02 | rule | 0 | 1 | 0 |
| 2024-07-02 | ml | 0 | 1 | 0 |
| 2024-07-03 | rule | 0 | 3 | 0 |
| 2024-07-03 | ml | 0 | 3 | 0 |
| 2024-07-09 | rule | 0 | 1 | 0 |
| 2024-07-09 | ml | 0 | 1 | 0 |
| 2024-07-17 | rule | 0 | 2 | 0 |
| 2024-07-17 | ml | 0 | 2 | 0 |
| 2024-07-18 | rule | 0 | 2 | 0 |
| 2024-07-18 | ml | 0 | 2 | 0 |
| 2024-08-11 | rule | 0 | 1 | 0 |
| 2024-08-11 | ml | 0 | 1 | 0 |
| 2024-08-14 | rule | 0 | 1 | 0 |
| 2024-08-14 | ml | 0 | 1 | 0 |
| 2024-08-20 | rule | 0 | 8 | 0 |
| 2024-08-20 | ml | 0 | 8 | 0 |
| 2024-08-21 | rule | 0 | 11 | 0 |
| 2024-08-21 | ml | 0 | 11 | 0 |
| 2024-08-22 | rule | 0 | 8 | 0 |
| 2024-08-22 | ml | 0 | 8 | 0 |
| 2024-08-27 | rule | 0 | 2 | 0 |
| 2024-08-27 | ml | 0 | 2 | 0 |
| 2024-09-13 | rule | 0 | 12 | 0 |
| 2024-09-13 | ml | 0 | 12 | 0 |
| 2024-09-16 | rule | 0 | 5 | 0 |
| 2024-09-16 | ml | 0 | 5 | 0 |
| 2024-09-17 | rule | 0 | 8 | 0 |
| 2024-09-17 | ml | 1 | 7 | 0 |
| 2024-09-18 | rule | 0 | 2 | 0 |
| 2024-09-18 | ml | 0 | 2 | 0 |
| 2024-09-19 | rule | 0 | 2 | 0 |
| 2024-09-19 | ml | 0 | 2 | 0 |
| 2024-09-23 | rule | 0 | 1 | 0 |
| 2024-09-23 | ml | 0 | 1 | 0 |
| 2024-09-24 | rule | 0 | 8 | 0 |
| 2024-09-24 | ml | 0 | 8 | 0 |
| 2024-09-25 | rule | 0 | 9 | 0 |
| 2024-09-25 | ml | 0 | 9 | 0 |
| 2024-10-01 | rule | 0 | 5 | 0 |
| 2024-10-01 | ml | 0 | 5 | 0 |
| 2024-10-03 | rule | 0 | 7 | 0 |
| 2024-10-03 | ml | 0 | 7 | 0 |
| 2024-10-08 | rule | 1 | 1 | 0 |
| 2024-10-08 | ml | 2 | 0 | 0 |
| 2024-10-16 | rule | 0 | 4 | 0 |
| 2024-10-16 | ml | 0 | 4 | 0 |
| 2024-10-26 | rule | 0 | 1 | 0 |
| 2024-10-26 | ml | 1 | 0 | 0 |
| 2024-11-02 | rule | 0 | 1 | 0 |
| 2024-11-02 | ml | 1 | 0 | 0 |
| 2024-11-03 | rule | 0 | 1 | 0 |
| 2024-11-03 | ml | 1 | 0 | 0 |
| 2024-12-05 | rule | 1 | 0 | 0 |
| 2024-12-05 | ml | 0 | 1 | 0 |
| 2024-12-15 | rule | 0 | 7 | 0 |
| 2024-12-15 | ml | 0 | 7 | 0 |
| 2024-12-17 | rule | 0 | 1 | 0 |
| 2024-12-17 | ml | 0 | 1 | 0 |
| 2024-12-19 | rule | 0 | 17 | 0 |
| 2024-12-19 | ml | 0 | 17 | 0 |
| 2025-01-06 | rule | 0 | 1 | 0 |
| 2025-01-06 | ml | 0 | 1 | 0 |
| 2025-01-08 | rule | 0 | 2 | 0 |
| 2025-01-08 | ml | 0 | 2 | 0 |
| 2025-01-09 | rule | 0 | 1 | 0 |
| 2025-01-09 | ml | 0 | 1 | 0 |
| 2025-01-12 | rule | 0 | 6 | 0 |
| 2025-01-12 | ml | 0 | 6 | 0 |
| 2025-01-20 | rule | 0 | 1 | 0 |
| 2025-01-20 | ml | 1 | 0 | 0 |
| 2025-01-28 | rule | 0 | 5 | 0 |
| 2025-01-28 | ml | 1 | 4 | 0 |
| 2025-01-29 | rule | 1 | 2 | 0 |
| 2025-01-29 | ml | 3 | 0 | 0 |
| 2025-01-30 | rule | 0 | 1 | 0 |
| 2025-01-30 | ml | 1 | 0 | 0 |
| 2025-01-31 | rule | 1 | 1 | 0 |
| 2025-01-31 | ml | 2 | 0 | 0 |
| 2025-02-07 | rule | 0 | 1 | 0 |
| 2025-02-07 | ml | 1 | 0 | 0 |
| 2025-02-13 | rule | 0 | 1 | 0 |
| 2025-02-13 | ml | 1 | 0 | 0 |
| 2025-02-14 | rule | 0 | 4 | 0 |
| 2025-02-14 | ml | 1 | 3 | 0 |
| 2025-02-28 | rule | 0 | 1 | 0 |
| 2025-02-28 | ml | 1 | 0 | 0 |
| 2025-03-01 | rule | 0 | 5 | 0 |
| 2025-03-01 | ml | 1 | 4 | 0 |
| 2025-03-02 | rule | 0 | 1 | 0 |
| 2025-03-02 | ml | 1 | 0 | 0 |
| 2025-03-16 | rule | 3 | 2 | 0 |
| 2025-03-16 | ml | 4 | 1 | 0 |
| 2025-03-17 | rule | 1 | 1 | 0 |
| 2025-03-17 | ml | 2 | 0 | 0 |
| 2025-03-19 | rule | 0 | 3 | 0 |
| 2025-03-19 | ml | 2 | 1 | 0 |
| 2025-03-20 | rule | 0 | 2 | 0 |
| 2025-03-20 | ml | 1 | 1 | 0 |
| 2025-03-23 | rule | 2 | 2 | 0 |
| 2025-03-23 | ml | 4 | 0 | 0 |
| 2025-03-24 | rule | 2 | 0 | 0 |
| 2025-03-24 | ml | 1 | 1 | 0 |
| 2025-03-29 | rule | 1 | 2 | 0 |
| 2025-03-29 | ml | 3 | 0 | 0 |
| 2025-03-30 | rule | 193 | 0 | 0 |
| 2025-03-30 | ml | 0 | 0 | 193 |
| 2025-03-30 | agents-informed | 0 | 0 | 1 |
| 2025-03-30 | hybrid-informed | 0 | 0 | 1 |
| 2025-03-30 | triage | 1 | 0 | 0 |
| 2025-03-30 | combined | 1 | 0 | 0 |
| 2025-03-31 | rule | 201 | 0 | 0 |
| 2025-03-31 | ml | 0 | 0 | 201 |
| 2025-03-31 | agents-informed | 0 | 0 | 3 |
| 2025-03-31 | hybrid-informed | 0 | 0 | 3 |
| 2025-03-31 | triage | 3 | 0 | 0 |
| 2025-03-31 | combined | 3 | 0 | 0 |
| 2025-04-01 | rule | 207 | 0 | 0 |
| 2025-04-01 | ml | 0 | 0 | 207 |
| 2025-04-02 | rule | 186 | 2 | 0 |
| 2025-04-02 | ml | 1 | 1 | 186 |
| 2025-04-02 | agents-informed | 0 | 0 | 2 |
| 2025-04-02 | hybrid-informed | 0 | 0 | 2 |
| 2025-04-02 | triage | 2 | 0 | 0 |
| 2025-04-02 | combined | 2 | 0 | 0 |
| 2025-04-03 | rule | 195 | 0 | 0 |
| 2025-04-03 | ml | 0 | 0 | 195 |
| 2025-04-03 | agents-informed | 0 | 0 | 1 |
| 2025-04-03 | hybrid-informed | 0 | 0 | 1 |
| 2025-04-03 | triage | 1 | 0 | 0 |
| 2025-04-03 | combined | 1 | 0 | 0 |
| 2025-04-04 | rule | 191 | 0 | 0 |
| 2025-04-04 | ml | 0 | 0 | 191 |
| 2025-04-04 | agents-informed | 0 | 0 | 1 |
| 2025-04-04 | hybrid-informed | 0 | 0 | 1 |
| 2025-04-04 | triage | 1 | 0 | 0 |
| 2025-04-04 | combined | 1 | 0 | 0 |
| 2025-04-05 | rule | 254 | 0 | 0 |
| 2025-04-05 | ml | 0 | 0 | 254 |
| 2025-04-05 | agents-informed | 0 | 0 | 4 |
| 2025-04-05 | hybrid-informed | 0 | 0 | 4 |
| 2025-04-05 | triage | 4 | 0 | 0 |
| 2025-04-05 | combined | 4 | 0 | 0 |
| 2025-04-06 | rule | 217 | 8 | 0 |
| 2025-04-06 | ml | 16 | 6 | 203 |
| 2025-04-06 | agents-informed | 0 | 0 | 2 |
| 2025-04-06 | hybrid-informed | 0 | 0 | 2 |
| 2025-04-06 | triage | 2 | 0 | 0 |
| 2025-04-06 | combined | 2 | 0 | 0 |
| 2025-04-07 | rule | 237 | 17 | 0 |
| 2025-04-07 | ml | 22 | 2 | 230 |
| 2025-04-07 | agents-informed | 0 | 0 | 2 |
| 2025-04-07 | hybrid-informed | 0 | 0 | 2 |
| 2025-04-07 | triage | 2 | 0 | 0 |
| 2025-04-07 | combined | 2 | 0 | 0 |
| 2025-04-08 | rule | 280 | 19 | 0 |
| 2025-04-08 | ml | 63 | 8 | 228 |
| 2025-04-09 | rule | 298 | 21 | 0 |
| 2025-04-09 | ml | 116 | 5 | 198 |
| 2025-04-09 | agents-informed | 0 | 0 | 2 |
| 2025-04-09 | hybrid-informed | 0 | 0 | 2 |
| 2025-04-09 | triage | 2 | 0 | 0 |
| 2025-04-09 | combined | 2 | 0 | 0 |
| 2025-04-10 | rule | 227 | 23 | 0 |
| 2025-04-10 | ml | 80 | 9 | 161 |
| 2025-04-10 | agents-informed | 0 | 0 | 3 |
| 2025-04-10 | hybrid-informed | 0 | 0 | 3 |
| 2025-04-10 | triage | 3 | 0 | 0 |
| 2025-04-10 | combined | 3 | 0 | 0 |
| 2025-04-11 | rule | 287 | 8 | 0 |
| 2025-04-11 | ml | 36 | 5 | 254 |
| 2025-04-11 | agents-informed | 0 | 0 | 1 |
| 2025-04-11 | hybrid-informed | 0 | 0 | 1 |
| 2025-04-11 | triage | 1 | 0 | 0 |
| 2025-04-11 | combined | 1 | 0 | 0 |
| 2025-04-12 | rule | 325 | 8 | 0 |
| 2025-04-12 | ml | 42 | 3 | 288 |
| 2025-04-12 | agents-informed | 0 | 0 | 4 |
| 2025-04-12 | hybrid-informed | 1 | 0 | 3 |
| 2025-04-12 | triage | 3 | 1 | 0 |
| 2025-04-12 | combined | 4 | 0 | 0 |
| 2025-04-13 | rule | 350 | 5 | 0 |
| 2025-04-13 | ml | 38 | 29 | 288 |
| 2025-04-13 | agents-informed | 0 | 0 | 1 |
| 2025-04-13 | hybrid-informed | 0 | 0 | 1 |
| 2025-04-13 | triage | 1 | 0 | 0 |
| 2025-04-13 | combined | 1 | 0 | 0 |
| 2025-04-14 | rule | 502 | 1 | 0 |
| 2025-04-14 | ml | 149 | 111 | 243 |
| 2025-04-14 | agents-informed | 0 | 0 | 3 |
| 2025-04-14 | hybrid-informed | 1 | 0 | 2 |
| 2025-04-14 | triage | 1 | 2 | 0 |
| 2025-04-14 | combined | 3 | 0 | 0 |
| 2025-04-15 | rule | 414 | 6 | 0 |
| 2025-04-15 | ml | 89 | 43 | 288 |
| 2025-04-15 | agents-informed | 0 | 0 | 6 |
| 2025-04-15 | hybrid-informed | 3 | 0 | 3 |
| 2025-04-15 | triage | 4 | 2 | 0 |
| 2025-04-15 | combined | 6 | 0 | 0 |
| 2025-04-16 | rule | 575 | 23 | 0 |
| 2025-04-16 | ml | 257 | 69 | 272 |
| 2025-04-16 | agents-informed | 0 | 0 | 4 |
| 2025-04-16 | hybrid-informed | 0 | 0 | 4 |
| 2025-04-16 | triage | 3 | 1 | 0 |
| 2025-04-16 | combined | 3 | 1 | 0 |
| 2025-04-17 | rule | 774 | 41 | 0 |
| 2025-04-17 | ml | 590 | 3 | 222 |
| 2025-04-17 | agents-informed | 1 | 0 | 4 |
| 2025-04-17 | hybrid-informed | 4 | 0 | 1 |
| 2025-04-17 | triage | 3 | 2 | 0 |
| 2025-04-17 | combined | 5 | 0 | 0 |
| 2025-04-18 | rule | 869 | 19 | 0 |
| 2025-04-18 | ml | 638 | 75 | 175 |
| 2025-04-18 | agents-informed | 1 | 0 | 10 |
| 2025-04-18 | hybrid-informed | 5 | 0 | 6 |
| 2025-04-18 | triage | 8 | 3 | 0 |
| 2025-04-18 | combined | 10 | 1 | 0 |
| 2025-04-19 | rule | 1408 | 17 | 0 |
| 2025-04-19 | ml | 755 | 449 | 221 |
| 2025-04-19 | agents-informed | 2 | 0 | 12 |
| 2025-04-19 | hybrid-informed | 3 | 0 | 11 |
| 2025-04-19 | triage | 10 | 4 | 0 |
| 2025-04-19 | combined | 13 | 1 | 0 |
| 2025-04-20 | rule | 2527 | 2 | 0 |
| 2025-04-20 | ml | 1433 | 899 | 197 |
| 2025-04-20 | agents-informed | 0 | 0 | 23 |
| 2025-04-20 | hybrid-informed | 3 | 0 | 20 |
| 2025-04-20 | triage | 17 | 6 | 0 |
| 2025-04-20 | combined | 15 | 8 | 0 |
| 2025-04-21 | rule | 2209 | 12 | 0 |
| 2025-04-21 | ml | 929 | 1078 | 214 |
| 2025-04-21 | agents-informed | 2 | 0 | 20 |
| 2025-04-21 | hybrid-informed | 0 | 0 | 22 |
| 2025-04-21 | triage | 18 | 4 | 0 |
| 2025-04-21 | combined | 11 | 11 | 0 |
| 2025-04-22 | rule | 2364 | 21 | 0 |
| 2025-04-22 | ml | 1117 | 993 | 275 |
| 2025-04-22 | agents-informed | 0 | 0 | 19 |
| 2025-04-22 | hybrid-informed | 3 | 0 | 16 |
| 2025-04-22 | triage | 15 | 4 | 0 |
| 2025-04-22 | combined | 16 | 3 | 0 |
| 2025-04-23 | rule | 2414 | 6 | 0 |
| 2025-04-23 | ml | 1202 | 950 | 268 |
| 2025-04-23 | agents-informed | 3 | 0 | 19 |
| 2025-04-23 | hybrid-informed | 4 | 0 | 18 |
| 2025-04-23 | triage | 16 | 6 | 0 |
| 2025-04-23 | combined | 19 | 3 | 0 |
| 2025-04-24 | rule | 2338 | 32 | 0 |
| 2025-04-24 | ml | 1075 | 1042 | 253 |
| 2025-04-24 | agents-informed | 2 | 0 | 22 |
| 2025-04-24 | hybrid-informed | 1 | 0 | 23 |
| 2025-04-24 | triage | 22 | 2 | 0 |
| 2025-04-24 | combined | 21 | 3 | 0 |
| 2025-04-25 | rule | 2343 | 19 | 0 |
| 2025-04-25 | ml | 1103 | 990 | 269 |
| 2025-04-25 | agents-informed | 2 | 0 | 14 |
| 2025-04-25 | hybrid-informed | 2 | 0 | 14 |
| 2025-04-25 | triage | 15 | 1 | 0 |
| 2025-04-25 | combined | 13 | 3 | 0 |
| 2025-04-26 | rule | 2319 | 12 | 0 |
| 2025-04-26 | ml | 986 | 1057 | 288 |
| 2025-04-26 | agents-informed | 1 | 0 | 23 |
| 2025-04-26 | hybrid-informed | 1 | 0 | 23 |
| 2025-04-26 | triage | 22 | 2 | 0 |
| 2025-04-26 | combined | 21 | 3 | 0 |
| 2025-04-27 | rule | 2145 | 2 | 0 |
| 2025-04-27 | ml | 845 | 1021 | 281 |
| 2025-04-27 | agents-informed | 0 | 0 | 17 |
| 2025-04-27 | hybrid-informed | 0 | 0 | 17 |
| 2025-04-27 | triage | 16 | 1 | 0 |
| 2025-04-27 | combined | 13 | 4 | 0 |
| 2025-04-28 | rule | 2006 | 5 | 0 |
| 2025-04-28 | ml | 706 | 1039 | 266 |
| 2025-04-28 | agents-informed | 1 | 0 | 28 |
| 2025-04-28 | hybrid-informed | 1 | 0 | 28 |
| 2025-04-28 | triage | 26 | 3 | 0 |
| 2025-04-28 | combined | 23 | 6 | 0 |
| 2025-04-29 | rule | 2208 | 14 | 0 |
| 2025-04-29 | ml | 1131 | 854 | 237 |
| 2025-04-29 | agents-informed | 1 | 0 | 25 |
| 2025-04-29 | hybrid-informed | 2 | 0 | 24 |
| 2025-04-29 | triage | 17 | 9 | 0 |
| 2025-04-29 | combined | 15 | 11 | 0 |
| 2025-04-30 | rule | 1230 | 3 | 0 |
| 2025-04-30 | ml | 704 | 254 | 275 |
| 2025-04-30 | agents-informed | 0 | 0 | 10 |
| 2025-04-30 | hybrid-informed | 0 | 0 | 10 |
| 2025-04-30 | triage | 7 | 3 | 0 |
| 2025-04-30 | combined | 6 | 4 | 0 |
| 2025-05-01 | rule | 37 | 0 | 0 |
| 2025-05-01 | ml | 21 | 10 | 6 |
| 2025-09-24 | rule | 2 | 1 | 0 |
| 2025-09-24 | ml | 3 | 0 | 0 |
| 2025-09-25 | rule | 0 | 2 | 0 |
| 2025-09-25 | ml | 2 | 0 | 0 |
| 2025-09-26 | rule | 6 | 4 | 0 |
| 2025-09-26 | ml | 10 | 0 | 0 |
| 2025-09-27 | rule | 0 | 8 | 0 |
| 2025-09-27 | ml | 8 | 0 | 0 |
| 2025-09-28 | rule | 1 | 1 | 0 |
| 2025-09-28 | ml | 2 | 0 | 0 |
| 2025-09-29 | rule | 1 | 4 | 0 |
| 2025-09-29 | ml | 5 | 0 | 0 |
| 2025-09-30 | rule | 9 | 6 | 0 |
| 2025-09-30 | ml | 15 | 0 | 0 |
| 2025-10-01 | rule | 2 | 10 | 0 |
| 2025-10-01 | ml | 12 | 0 | 0 |
| 2025-10-02 | rule | 6 | 4 | 0 |
| 2025-10-02 | ml | 10 | 0 | 0 |
| 2025-10-03 | rule | 3 | 5 | 0 |
| 2025-10-03 | ml | 8 | 0 | 0 |
| 2025-10-04 | rule | 3 | 7 | 0 |
| 2025-10-04 | ml | 10 | 0 | 0 |
| 2025-10-05 | rule | 21 | 2 | 0 |
| 2025-10-05 | ml | 23 | 0 | 0 |
| 2025-10-06 | rule | 10 | 0 | 0 |
| 2025-10-06 | ml | 10 | 0 | 0 |
| 2025-10-07 | rule | 2 | 0 | 0 |
| 2025-10-07 | ml | 0 | 0 | 2 |

### Latency and cost

| Method | Alerts | p50 s | p95 s | Mean calls | Mean tokens | With errors |
| --- | --- | --- | --- | --- | --- | --- |
| rule | 33075 | 0.002 | 0.007 | 0.000 | 0.000 | 0 |
| ml | 33075 | 0.181 | 0.181 | 0.000 | 0.000 | 7529 |
| agents-informed | 304 | 30.118 | 45.045 | 4.293 | 12937.398 | 288 |
| hybrid-informed | 304 | 30.434 | 45.361 | 4.293 | 12937.398 | 288 |
| triage | 304 | 0.046 | 2.145 | 0.888 | 557.829 | 0 |
| combined | 304 | 0.339 | 2.438 | 0.888 | 557.829 | 0 |

Typed facts in an `other` bucket: not run

### Two-reviewer sample

not yet reviewed: a sheet is not filled in

## ait_santos (test_ood split; not real-world)

### Parse rates

not run

Counts only for this suite (ARCHITECTURE 17.8).
408 alerts: 5 on labelled attack lines, 403 on unlabelled activity.

### Step coverage

| Organisation | Step | Labelled lines | Covered by an alert | Alerts | Method | Escalated | Closed | To a human | No result |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| - | attacker_change_user | 3 | no | 0 | rule | 0 | 0 | 0 | 0 |
| - | attacker_change_user | 3 | no | 0 | ml | 0 | 0 | 0 | 0 |
| - | attacker_change_user | 3 | no | 0 | agents-informed | 0 | 0 | 0 | 0 |
| - | attacker_change_user | 3 | no | 0 | hybrid-informed | 0 | 0 | 0 | 0 |
| - | attacker_change_user | 3 | no | 0 | triage | 0 | 0 | 0 | 0 |
| - | attacker_change_user | 3 | no | 0 | combined | 0 | 0 | 0 | 0 |
| - | attacker_http | 7786 | yes | 4 | rule | 4 | 0 | 0 | 0 |
| - | attacker_http | 7786 | yes | 4 | ml | 3 | 1 | 0 | 0 |
| - | attacker_http | 7786 | yes | 4 | agents-informed | 3 | 0 | 1 | 0 |
| - | attacker_http | 7786 | yes | 4 | hybrid-informed | 1 | 0 | 3 | 0 |
| - | attacker_http | 7786 | yes | 4 | triage | 4 | 0 | 0 | 0 |
| - | attacker_http | 7786 | yes | 4 | combined | 3 | 1 | 0 | 0 |
| - | dirb | 4462 | yes | 2 | rule | 2 | 0 | 0 | 0 |
| - | dirb | 4462 | yes | 2 | ml | 2 | 0 | 0 | 0 |
| - | dirb | 4462 | yes | 2 | agents-informed | 1 | 0 | 1 | 0 |
| - | dirb | 4462 | yes | 2 | hybrid-informed | 0 | 0 | 2 | 0 |
| - | dirb | 4462 | yes | 2 | triage | 2 | 0 | 0 | 0 |
| - | dirb | 4462 | yes | 2 | combined | 2 | 0 | 0 | 0 |
| - | escalate | 14 | yes | 2 | rule | 2 | 0 | 0 | 0 |
| - | escalate | 14 | yes | 2 | ml | 0 | 1 | 1 | 0 |
| - | escalate | 14 | yes | 2 | agents-informed | 1 | 0 | 1 | 0 |
| - | escalate | 14 | yes | 2 | hybrid-informed | 1 | 0 | 1 | 0 |
| - | escalate | 14 | yes | 2 | triage | 2 | 0 | 0 | 0 |
| - | escalate | 14 | yes | 2 | combined | 1 | 1 | 0 | 0 |
| - | escalated_command | 7 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| - | escalated_command | 7 | yes | 1 | ml | 0 | 0 | 1 | 0 |
| - | escalated_command | 7 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| - | escalated_command | 7 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| - | escalated_command | 7 | yes | 1 | triage | 1 | 0 | 0 | 0 |
| - | escalated_command | 7 | yes | 1 | combined | 1 | 0 | 0 | 0 |
| - | escalated_sudo_command | 7 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| - | escalated_sudo_command | 7 | yes | 1 | ml | 0 | 0 | 1 | 0 |
| - | escalated_sudo_command | 7 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| - | escalated_sudo_command | 7 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| - | escalated_sudo_command | 7 | yes | 1 | triage | 1 | 0 | 0 | 0 |
| - | escalated_sudo_command | 7 | yes | 1 | combined | 1 | 0 | 0 | 0 |
| - | escalated_sudo_session | 6 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| - | escalated_sudo_session | 6 | yes | 1 | ml | 0 | 0 | 1 | 0 |
| - | escalated_sudo_session | 6 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| - | escalated_sudo_session | 6 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| - | escalated_sudo_session | 6 | yes | 1 | triage | 1 | 0 | 0 | 0 |
| - | escalated_sudo_session | 6 | yes | 1 | combined | 1 | 0 | 0 | 0 |
| - | foothold | 7790 | yes | 4 | rule | 4 | 0 | 0 | 0 |
| - | foothold | 7790 | yes | 4 | ml | 3 | 1 | 0 | 0 |
| - | foothold | 7790 | yes | 4 | agents-informed | 3 | 0 | 1 | 0 |
| - | foothold | 7790 | yes | 4 | hybrid-informed | 1 | 0 | 3 | 0 |
| - | foothold | 7790 | yes | 4 | triage | 4 | 0 | 0 | 0 |
| - | foothold | 7790 | yes | 4 | combined | 3 | 1 | 0 | 0 |
| - | service_scan | 12 | yes | 2 | rule | 2 | 0 | 0 | 0 |
| - | service_scan | 12 | yes | 2 | ml | 2 | 0 | 0 | 0 |
| - | service_scan | 12 | yes | 2 | agents-informed | 1 | 0 | 1 | 0 |
| - | service_scan | 12 | yes | 2 | hybrid-informed | 0 | 0 | 2 | 0 |
| - | service_scan | 12 | yes | 2 | triage | 2 | 0 | 0 | 0 |
| - | service_scan | 12 | yes | 2 | combined | 2 | 0 | 0 | 0 |
| - | webshell_cmd | 32 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| - | webshell_cmd | 32 | yes | 1 | ml | 0 | 1 | 0 | 0 |
| - | webshell_cmd | 32 | yes | 1 | agents-informed | 1 | 0 | 0 | 0 |
| - | webshell_cmd | 32 | yes | 1 | hybrid-informed | 1 | 0 | 0 | 0 |
| - | webshell_cmd | 32 | yes | 1 | triage | 1 | 0 | 0 | 0 |
| - | webshell_cmd | 32 | yes | 1 | combined | 0 | 1 | 0 | 0 |
| - | webshell_upload | 3 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| - | webshell_upload | 3 | yes | 1 | ml | 1 | 0 | 0 | 0 |
| - | webshell_upload | 3 | yes | 1 | agents-informed | 1 | 0 | 0 | 0 |
| - | webshell_upload | 3 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| - | webshell_upload | 3 | yes | 1 | triage | 1 | 0 | 0 | 0 |
| - | webshell_upload | 3 | yes | 1 | combined | 1 | 0 | 0 | 0 |
| - | wpscan | 3285 | yes | 3 | rule | 3 | 0 | 0 | 0 |
| - | wpscan | 3285 | yes | 3 | ml | 2 | 1 | 0 | 0 |
| - | wpscan | 3285 | yes | 3 | agents-informed | 2 | 0 | 1 | 0 |
| - | wpscan | 3285 | yes | 3 | hybrid-informed | 1 | 0 | 2 | 0 |
| - | wpscan | 3285 | yes | 3 | triage | 3 | 0 | 0 | 0 |
| - | wpscan | 3285 | yes | 3 | combined | 2 | 1 | 0 | 0 |

### Benign load

Alerts raised: 403.

| Method | Raised | Escalated | Closed | To a human | No result |
| --- | --- | --- | --- | --- | --- |
| rule | 403 | 73 | 330 | 0 | 0 |
| ml | 403 | 0 | 340 | 63 | 0 |
| agents-informed | 403 | 22 | 0 | 178 | 203 |
| hybrid-informed | 403 | 22 | 0 | 178 | 203 |
| triage | 403 | 70 | 130 | 0 | 203 |
| combined | 403 | 22 | 178 | 0 | 203 |

### Latency and cost

| Method | Alerts | p50 s | p95 s | Mean calls | Mean tokens | With errors |
| --- | --- | --- | --- | --- | --- | --- |
| rule | 408 | 0.000 | 0.000 | 0.000 | 0.000 | 0 |
| ml | 408 | 0.031 | 0.031 | 0.000 | 0.000 | 64 |
| agents-informed | 205 | 32.880 | 42.823 | 4.493 | 14230.737 | 180 |
| hybrid-informed | 205 | 32.935 | 42.877 | 4.493 | 14230.737 | 180 |
| triage | 205 | 1.985 | 2.267 | 1.912 | 1086.849 | 0 |
| combined | 205 | 2.039 | 2.321 | 1.912 | 1086.849 | 0 |

Typed facts in an `other` bucket: not run

## ait_rm (DEV split only, not a headline result; not real-world)

### Parse rates

not run

Counts only for this suite (ARCHITECTURE 17.8).
244 alerts: 5 on labelled attack lines, 239 on unlabelled activity.

### Step coverage

| Organisation | Step | Labelled lines | Covered by an alert | Alerts | Method | Escalated | Closed | To a human | No result |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| - | attacker_change_user | 2 | no | 0 | rule | 0 | 0 | 0 | 0 |
| - | attacker_change_user | 2 | no | 0 | agents-informed | 0 | 0 | 0 | 0 |
| - | attacker_change_user | 2 | no | 0 | hybrid-informed | 0 | 0 | 0 | 0 |
| - | attacker_change_user | 2 | no | 0 | triage | 0 | 0 | 0 | 0 |
| - | attacker_http | 7687 | yes | 4 | rule | 4 | 0 | 0 | 0 |
| - | attacker_http | 7687 | yes | 4 | agents-informed | 2 | 0 | 2 | 0 |
| - | attacker_http | 7687 | yes | 4 | hybrid-informed | 1 | 0 | 3 | 0 |
| - | attacker_http | 7687 | yes | 4 | triage | 4 | 0 | 0 | 0 |
| - | dirb | 4462 | yes | 2 | rule | 2 | 0 | 0 | 0 |
| - | dirb | 4462 | yes | 2 | agents-informed | 0 | 0 | 2 | 0 |
| - | dirb | 4462 | yes | 2 | hybrid-informed | 0 | 0 | 2 | 0 |
| - | dirb | 4462 | yes | 2 | triage | 2 | 0 | 0 | 0 |
| - | escalate | 10 | yes | 2 | rule | 2 | 0 | 0 | 0 |
| - | escalate | 10 | yes | 2 | agents-informed | 1 | 0 | 1 | 0 |
| - | escalate | 10 | yes | 2 | hybrid-informed | 1 | 0 | 1 | 0 |
| - | escalate | 10 | yes | 2 | triage | 2 | 0 | 0 | 0 |
| - | escalated_command | 4 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| - | escalated_command | 4 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| - | escalated_command | 4 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| - | escalated_command | 4 | yes | 1 | triage | 1 | 0 | 0 | 0 |
| - | escalated_sudo_command | 4 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| - | escalated_sudo_command | 4 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| - | escalated_sudo_command | 4 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| - | escalated_sudo_command | 4 | yes | 1 | triage | 1 | 0 | 0 | 0 |
| - | escalated_sudo_session | 3 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| - | escalated_sudo_session | 3 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| - | escalated_sudo_session | 3 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| - | escalated_sudo_session | 3 | yes | 1 | triage | 1 | 0 | 0 | 0 |
| - | foothold | 7691 | yes | 4 | rule | 4 | 0 | 0 | 0 |
| - | foothold | 7691 | yes | 4 | agents-informed | 2 | 0 | 2 | 0 |
| - | foothold | 7691 | yes | 4 | hybrid-informed | 1 | 0 | 3 | 0 |
| - | foothold | 7691 | yes | 4 | triage | 4 | 0 | 0 | 0 |
| - | service_scan | 12 | yes | 2 | rule | 2 | 0 | 0 | 0 |
| - | service_scan | 12 | yes | 2 | agents-informed | 1 | 0 | 1 | 0 |
| - | service_scan | 12 | yes | 2 | hybrid-informed | 0 | 0 | 2 | 0 |
| - | service_scan | 12 | yes | 2 | triage | 2 | 0 | 0 | 0 |
| - | webshell_cmd | 32 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| - | webshell_cmd | 32 | yes | 1 | agents-informed | 1 | 0 | 0 | 0 |
| - | webshell_cmd | 32 | yes | 1 | hybrid-informed | 1 | 0 | 0 | 0 |
| - | webshell_cmd | 32 | yes | 1 | triage | 1 | 0 | 0 | 0 |
| - | webshell_upload | 3 | yes | 1 | rule | 1 | 0 | 0 | 0 |
| - | webshell_upload | 3 | yes | 1 | agents-informed | 0 | 0 | 1 | 0 |
| - | webshell_upload | 3 | yes | 1 | hybrid-informed | 0 | 0 | 1 | 0 |
| - | webshell_upload | 3 | yes | 1 | triage | 1 | 0 | 0 | 0 |
| - | wpscan | 3186 | yes | 3 | rule | 3 | 0 | 0 | 0 |
| - | wpscan | 3186 | yes | 3 | agents-informed | 2 | 0 | 1 | 0 |
| - | wpscan | 3186 | yes | 3 | hybrid-informed | 1 | 0 | 2 | 0 |
| - | wpscan | 3186 | yes | 3 | triage | 3 | 0 | 0 | 0 |

### Benign load

Alerts raised: 239.

| Method | Raised | Escalated | Closed | To a human | No result |
| --- | --- | --- | --- | --- | --- |
| rule | 239 | 57 | 182 | 0 | 0 |
| agents-informed | 239 | 0 | 0 | 50 | 189 |
| hybrid-informed | 239 | 0 | 0 | 50 | 189 |
| triage | 239 | 18 | 42 | 0 | 179 |

### Latency and cost

| Method | Alerts | p50 s | p95 s | Mean calls | Mean tokens | With errors |
| --- | --- | --- | --- | --- | --- | --- |
| rule | 244 | 0.000 | 0.000 | 0.000 | 0.000 | 0 |
| agents-informed | 55 | 37.914 | 64.846 | 3.673 | 11405.745 | 53 |
| hybrid-informed | 55 | 38.113 | 65.044 | 3.673 | 11405.745 | 53 |
| triage | 65 | 1.984 | 2.284 | 1.938 | 1254.385 | 0 |

Typed facts in an `other` bucket: 19.8%

## DEV split numbers (not a headline result)

### real_alerts (DEV)

The attack-type majority is fitted on these same alerts.


| Method | Metric | Decided [95% interval] | Strict [95% interval] | Coverage |
| --- | --- | --- | --- | --- |
| novelty | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| novelty | accuracy | 0.577 [0.481, 0.637] | 0.577 [0.481, 0.637] | 1.000 |
| novelty | balanced_accuracy | 0.678 [0.542, 0.719] | 0.678 [0.542, 0.719] | 1.000 |
| novelty | precision | 0.330 [0.166, 0.573] | 0.330 [0.166, 0.573] | 1.000 |
| novelty | recall | 0.862 [0.769, 0.918] | 0.862 [0.769, 0.918] | 1.000 |
| novelty | f1 | 0.477 [0.273, 0.699] | 0.477 [0.273, 0.699] | 1.000 |
| novelty | mcc | 0.302 [0.108, 0.386] | 0.302 [0.108, 0.386] | 1.000 |
| novelty | missed_attack_rate | 0.138 [0.082, 0.231] | 0.138 [0.082, 0.231] | 1.000 |
| novelty | tp | 1130 | 1130 | 1.000 |
| novelty | fp | 2298 | 2298 | 1.000 |
| novelty | fn | 181 | 181 | 1.000 |
| novelty | tn | 2252 | 2252 | 1.000 |
| ml | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| ml | accuracy | 0.895 [0.750, 0.944] | 0.895 [0.750, 0.944] | 1.000 |
| ml | balanced_accuracy | 0.904 [0.753, 0.935] | 0.904 [0.753, 0.935] | 1.000 |
| ml | precision | 0.702 [0.542, 0.821] | 0.702 [0.542, 0.821] | 1.000 |
| ml | recall | 0.921 [0.881, 0.946] | 0.921 [0.881, 0.946] | 1.000 |
| ml | f1 | 0.797 [0.682, 0.869] | 0.797 [0.682, 0.869] | 1.000 |
| ml | mcc | 0.740 [0.523, 0.817] | 0.740 [0.523, 0.817] | 1.000 |
| ml | missed_attack_rate | 0.079 [0.054, 0.119] | 0.079 [0.054, 0.119] | 1.000 |
| ml | tp | 1207 | 1207 | 1.000 |
| ml | fp | 512 | 512 | 1.000 |
| ml | fn | 104 | 104 | 1.000 |
| ml | tn | 4038 | 4038 | 1.000 |
| agents-blind | coverage | 0.115 [0.038, 0.273] | 0.115 [0.038, 0.273] | 0.115 |
| agents-blind | accuracy | 0.739 [0.375, 0.935] | 0.085 [0.019, 0.225] | 0.115 |
| agents-blind | balanced_accuracy | 0.500 [0.500, 0.500] | 0.207 [0.069, 0.375] | 0.115 |
| agents-blind | precision | 0.739 [0.375, 0.935] | 0.097 [0.021, 0.292] | 0.115 |
| agents-blind | recall | 1.000 [1.000, 1.000] | 0.415 [0.139, 0.750] | 0.115 |
| agents-blind | f1 | 0.850 [0.545, 0.967] | 0.157 [0.038, 0.367] | 0.115 |
| agents-blind | mcc | n/a | -0.727 [-0.909, -0.462] | 0.115 |
| agents-blind | missed_attack_rate | 0.000 [0.000, 0.000] | 0.585 [0.250, 0.861] | 0.115 |
| agents-blind | tp | 17 | 17 | 0.115 |
| agents-blind | fp | 6 | 159 | 0.115 |
| agents-blind | fn | 0 | 24 | 0.115 |
| agents-blind | tn | 0 | 0 | 0.115 |
| always-attack, on the 200 alerts of agents-blind | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 200 alerts of agents-blind | accuracy | 0.205 [0.074, 0.475] | 0.205 [0.074, 0.475] | 1.000 |
| always-attack, on the 200 alerts of agents-blind | balanced_accuracy | 0.500 [0.500, 0.500] | 0.500 [0.500, 0.500] | 1.000 |
| always-attack, on the 200 alerts of agents-blind | precision | 0.205 [0.074, 0.475] | 0.205 [0.074, 0.475] | 1.000 |
| always-attack, on the 200 alerts of agents-blind | recall | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 200 alerts of agents-blind | f1 | 0.340 [0.137, 0.644] | 0.340 [0.137, 0.644] | 1.000 |
| always-attack, on the 200 alerts of agents-blind | mcc | n/a | n/a | 1.000 |
| always-attack, on the 200 alerts of agents-blind | missed_attack_rate | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 1.000 |
| always-attack, on the 200 alerts of agents-blind | tp | 41 | 41 | 1.000 |
| always-attack, on the 200 alerts of agents-blind | fp | 159 | 159 | 1.000 |
| always-attack, on the 200 alerts of agents-blind | fn | 0 | 0 | 1.000 |
| always-attack, on the 200 alerts of agents-blind | tn | 0 | 0 | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | accuracy | 0.890 [0.750, 0.952] | 0.890 [0.750, 0.952] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | balanced_accuracy | 0.895 [0.761, 0.942] | 0.895 [0.761, 0.942] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | precision | 0.673 [0.385, 0.835] | 0.673 [0.385, 0.835] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | recall | 0.902 [0.714, 0.978] | 0.902 [0.714, 0.978] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | f1 | 0.771 [0.507, 0.881] | 0.771 [0.507, 0.881] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | mcc | 0.714 [0.426, 0.829] | 0.714 [0.426, 0.829] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | missed_attack_rate | 0.098 [0.022, 0.286] | 0.098 [0.022, 0.286] | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | tp | 37 | 37 | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | fp | 18 | 18 | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | fn | 4 | 4 | 1.000 |
| attack-type majority (dev), on the 200 alerts of agents-blind | tn | 141 | 141 | 1.000 |
| agents-informed | coverage | 0.157 [0.062, 0.361] | 0.157 [0.062, 0.361] | 0.157 |
| agents-informed | accuracy | 0.667 [0.286, 0.917] | 0.105 [0.024, 0.284] | 0.157 |
| agents-informed | balanced_accuracy | 0.500 [0.500, 0.500] | 0.276 [0.107, 0.433] | 0.157 |
| agents-informed | precision | 0.667 [0.286, 0.917] | 0.114 [0.026, 0.333] | 0.157 |
| agents-informed | recall | 1.000 [1.000, 1.000] | 0.552 [0.214, 0.867] | 0.157 |
| agents-informed | f1 | 0.800 [0.444, 0.957] | 0.189 [0.047, 0.443] | 0.157 |
| agents-informed | mcc | n/a | -0.630 [-0.874, -0.320] | 0.157 |
| agents-informed | missed_attack_rate | 0.000 [0.000, 0.000] | 0.448 [0.133, 0.786] | 0.157 |
| agents-informed | tp | 16 | 16 | 0.157 |
| agents-informed | fp | 8 | 124 | 0.157 |
| agents-informed | fn | 0 | 13 | 0.157 |
| agents-informed | tn | 0 | 0 | 0.157 |
| always-attack, on the 153 alerts of agents-informed | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 153 alerts of agents-informed | accuracy | 0.190 [0.068, 0.468] | 0.190 [0.068, 0.468] | 1.000 |
| always-attack, on the 153 alerts of agents-informed | balanced_accuracy | 0.500 [0.500, 0.500] | 0.500 [0.500, 0.500] | 1.000 |
| always-attack, on the 153 alerts of agents-informed | precision | 0.190 [0.068, 0.468] | 0.190 [0.068, 0.468] | 1.000 |
| always-attack, on the 153 alerts of agents-informed | recall | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 153 alerts of agents-informed | f1 | 0.319 [0.128, 0.637] | 0.319 [0.128, 0.637] | 1.000 |
| always-attack, on the 153 alerts of agents-informed | mcc | n/a | n/a | 1.000 |
| always-attack, on the 153 alerts of agents-informed | missed_attack_rate | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 1.000 |
| always-attack, on the 153 alerts of agents-informed | tp | 29 | 29 | 1.000 |
| always-attack, on the 153 alerts of agents-informed | fp | 124 | 124 | 1.000 |
| always-attack, on the 153 alerts of agents-informed | fn | 0 | 0 | 1.000 |
| always-attack, on the 153 alerts of agents-informed | tn | 0 | 0 | 1.000 |
| attack-type majority (dev), on the 153 alerts of agents-informed | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| attack-type majority (dev), on the 153 alerts of agents-informed | accuracy | 0.869 [0.676, 0.944] | 0.869 [0.676, 0.944] | 1.000 |
| attack-type majority (dev), on the 153 alerts of agents-informed | balanced_accuracy | 0.880 [0.691, 0.941] | 0.880 [0.691, 0.941] | 1.000 |
| attack-type majority (dev), on the 153 alerts of agents-informed | precision | 0.605 [0.308, 0.809] | 0.605 [0.308, 0.809] | 1.000 |
| attack-type majority (dev), on the 153 alerts of agents-informed | recall | 0.897 [0.667, 1.000] | 0.897 [0.667, 1.000] | 1.000 |
| attack-type majority (dev), on the 153 alerts of agents-informed | f1 | 0.722 [0.435, 0.867] | 0.722 [0.435, 0.867] | 1.000 |
| attack-type majority (dev), on the 153 alerts of agents-informed | mcc | 0.662 [0.328, 0.822] | 0.662 [0.328, 0.822] | 1.000 |
| attack-type majority (dev), on the 153 alerts of agents-informed | missed_attack_rate | 0.103 [0.000, 0.333] | 0.103 [0.000, 0.333] | 1.000 |
| attack-type majority (dev), on the 153 alerts of agents-informed | tp | 26 | 26 | 1.000 |
| attack-type majority (dev), on the 153 alerts of agents-informed | fp | 17 | 17 | 1.000 |
| attack-type majority (dev), on the 153 alerts of agents-informed | fn | 3 | 3 | 1.000 |
| attack-type majority (dev), on the 153 alerts of agents-informed | tn | 107 | 107 | 1.000 |
| hybrid-informed | coverage | 0.160 [0.082, 0.330] | 0.160 [0.082, 0.330] | 0.160 |
| hybrid-informed | accuracy | 0.500 [0.238, 0.744] | 0.080 [0.026, 0.193] | 0.160 |
| hybrid-informed | balanced_accuracy | 0.500 [0.500, 0.500] | 0.195 [0.103, 0.308] | 0.160 |
| hybrid-informed | precision | 0.500 [0.238, 0.744] | 0.091 [0.028, 0.259] | 0.160 |
| hybrid-informed | recall | 1.000 [1.000, 1.000] | 0.390 [0.207, 0.615] | 0.160 |
| hybrid-informed | f1 | 0.667 [0.384, 0.853] | 0.148 [0.050, 0.324] | 0.160 |
| hybrid-informed | mcc | n/a | -0.744 [-0.864, -0.580] | 0.160 |
| hybrid-informed | missed_attack_rate | 0.000 [0.000, 0.000] | 0.610 [0.385, 0.793] | 0.160 |
| hybrid-informed | tp | 16 | 16 | 0.160 |
| hybrid-informed | fp | 16 | 159 | 0.160 |
| hybrid-informed | fn | 0 | 25 | 0.160 |
| hybrid-informed | tn | 0 | 0 | 0.160 |
| always-attack, on the 200 alerts of hybrid-informed | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | accuracy | 0.205 [0.074, 0.475] | 0.205 [0.074, 0.475] | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | balanced_accuracy | 0.500 [0.500, 0.500] | 0.500 [0.500, 0.500] | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | precision | 0.205 [0.074, 0.475] | 0.205 [0.074, 0.475] | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | recall | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | f1 | 0.340 [0.137, 0.644] | 0.340 [0.137, 0.644] | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | mcc | n/a | n/a | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | missed_attack_rate | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | tp | 41 | 41 | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | fp | 159 | 159 | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | fn | 0 | 0 | 1.000 |
| always-attack, on the 200 alerts of hybrid-informed | tn | 0 | 0 | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | accuracy | 0.890 [0.750, 0.952] | 0.890 [0.750, 0.952] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | balanced_accuracy | 0.895 [0.761, 0.942] | 0.895 [0.761, 0.942] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | precision | 0.673 [0.385, 0.835] | 0.673 [0.385, 0.835] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | recall | 0.902 [0.714, 0.978] | 0.902 [0.714, 0.978] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | f1 | 0.771 [0.507, 0.881] | 0.771 [0.507, 0.881] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | mcc | 0.714 [0.426, 0.829] | 0.714 [0.426, 0.829] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | missed_attack_rate | 0.098 [0.022, 0.286] | 0.098 [0.022, 0.286] | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | tp | 37 | 37 | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | fp | 18 | 18 | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | fn | 4 | 4 | 1.000 |
| attack-type majority (dev), on the 200 alerts of hybrid-informed | tn | 141 | 141 | 1.000 |
| triage | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| triage | accuracy | 0.860 [0.698, 0.932] | 0.860 [0.698, 0.932] | 1.000 |
| triage | balanced_accuracy | 0.849 [0.705, 0.962] | 0.849 [0.705, 0.962] | 1.000 |
| triage | precision | 0.618 [0.383, 0.792] | 0.618 [0.383, 0.792] | 1.000 |
| triage | recall | 0.829 [0.644, 1.000] | 0.829 [0.644, 1.000] | 1.000 |
| triage | f1 | 0.708 [0.538, 0.836] | 0.708 [0.538, 0.836] | 1.000 |
| triage | mcc | 0.630 [0.392, 0.801] | 0.630 [0.392, 0.801] | 1.000 |
| triage | missed_attack_rate | 0.171 [0.000, 0.356] | 0.171 [0.000, 0.356] | 1.000 |
| triage | tp | 34 | 34 | 1.000 |
| triage | fp | 21 | 21 | 1.000 |
| triage | fn | 7 | 7 | 1.000 |
| triage | tn | 138 | 138 | 1.000 |
| always-attack, on the 200 alerts of triage | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 200 alerts of triage | accuracy | 0.205 [0.074, 0.475] | 0.205 [0.074, 0.475] | 1.000 |
| always-attack, on the 200 alerts of triage | balanced_accuracy | 0.500 [0.500, 0.500] | 0.500 [0.500, 0.500] | 1.000 |
| always-attack, on the 200 alerts of triage | precision | 0.205 [0.074, 0.475] | 0.205 [0.074, 0.475] | 1.000 |
| always-attack, on the 200 alerts of triage | recall | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 200 alerts of triage | f1 | 0.340 [0.137, 0.644] | 0.340 [0.137, 0.644] | 1.000 |
| always-attack, on the 200 alerts of triage | mcc | n/a | n/a | 1.000 |
| always-attack, on the 200 alerts of triage | missed_attack_rate | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 1.000 |
| always-attack, on the 200 alerts of triage | tp | 41 | 41 | 1.000 |
| always-attack, on the 200 alerts of triage | fp | 159 | 159 | 1.000 |
| always-attack, on the 200 alerts of triage | fn | 0 | 0 | 1.000 |
| always-attack, on the 200 alerts of triage | tn | 0 | 0 | 1.000 |
| attack-type majority (dev), on the 200 alerts of triage | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| attack-type majority (dev), on the 200 alerts of triage | accuracy | 0.890 [0.750, 0.952] | 0.890 [0.750, 0.952] | 1.000 |
| attack-type majority (dev), on the 200 alerts of triage | balanced_accuracy | 0.895 [0.761, 0.942] | 0.895 [0.761, 0.942] | 1.000 |
| attack-type majority (dev), on the 200 alerts of triage | precision | 0.673 [0.385, 0.835] | 0.673 [0.385, 0.835] | 1.000 |
| attack-type majority (dev), on the 200 alerts of triage | recall | 0.902 [0.714, 0.978] | 0.902 [0.714, 0.978] | 1.000 |
| attack-type majority (dev), on the 200 alerts of triage | f1 | 0.771 [0.507, 0.881] | 0.771 [0.507, 0.881] | 1.000 |
| attack-type majority (dev), on the 200 alerts of triage | mcc | 0.714 [0.426, 0.829] | 0.714 [0.426, 0.829] | 1.000 |
| attack-type majority (dev), on the 200 alerts of triage | missed_attack_rate | 0.098 [0.022, 0.286] | 0.098 [0.022, 0.286] | 1.000 |
| attack-type majority (dev), on the 200 alerts of triage | tp | 37 | 37 | 1.000 |
| attack-type majority (dev), on the 200 alerts of triage | fp | 18 | 18 | 1.000 |
| attack-type majority (dev), on the 200 alerts of triage | fn | 4 | 4 | 1.000 |
| attack-type majority (dev), on the 200 alerts of triage | tn | 141 | 141 | 1.000 |
| combined | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| combined | accuracy | 0.905 [0.779, 0.958] | 0.905 [0.779, 0.958] | 1.000 |
| combined | balanced_accuracy | 0.913 [0.799, 0.958] | 0.913 [0.799, 0.958] | 1.000 |
| combined | precision | 0.704 [0.410, 0.875] | 0.704 [0.410, 0.875] | 1.000 |
| combined | recall | 0.927 [0.806, 1.000] | 0.927 [0.806, 1.000] | 1.000 |
| combined | f1 | 0.800 [0.550, 0.904] | 0.800 [0.550, 0.904] | 1.000 |
| combined | mcc | 0.751 [0.497, 0.864] | 0.751 [0.497, 0.864] | 1.000 |
| combined | missed_attack_rate | 0.073 [0.000, 0.194] | 0.073 [0.000, 0.194] | 1.000 |
| combined | tp | 38 | 38 | 1.000 |
| combined | fp | 16 | 16 | 1.000 |
| combined | fn | 3 | 3 | 1.000 |
| combined | tn | 143 | 143 | 1.000 |
| always-attack, on the 200 alerts of combined | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 200 alerts of combined | accuracy | 0.205 [0.074, 0.475] | 0.205 [0.074, 0.475] | 1.000 |
| always-attack, on the 200 alerts of combined | balanced_accuracy | 0.500 [0.500, 0.500] | 0.500 [0.500, 0.500] | 1.000 |
| always-attack, on the 200 alerts of combined | precision | 0.205 [0.074, 0.475] | 0.205 [0.074, 0.475] | 1.000 |
| always-attack, on the 200 alerts of combined | recall | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack, on the 200 alerts of combined | f1 | 0.340 [0.137, 0.644] | 0.340 [0.137, 0.644] | 1.000 |
| always-attack, on the 200 alerts of combined | mcc | n/a | n/a | 1.000 |
| always-attack, on the 200 alerts of combined | missed_attack_rate | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 1.000 |
| always-attack, on the 200 alerts of combined | tp | 41 | 41 | 1.000 |
| always-attack, on the 200 alerts of combined | fp | 159 | 159 | 1.000 |
| always-attack, on the 200 alerts of combined | fn | 0 | 0 | 1.000 |
| always-attack, on the 200 alerts of combined | tn | 0 | 0 | 1.000 |
| attack-type majority (dev), on the 200 alerts of combined | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| attack-type majority (dev), on the 200 alerts of combined | accuracy | 0.890 [0.750, 0.952] | 0.890 [0.750, 0.952] | 1.000 |
| attack-type majority (dev), on the 200 alerts of combined | balanced_accuracy | 0.895 [0.761, 0.942] | 0.895 [0.761, 0.942] | 1.000 |
| attack-type majority (dev), on the 200 alerts of combined | precision | 0.673 [0.385, 0.835] | 0.673 [0.385, 0.835] | 1.000 |
| attack-type majority (dev), on the 200 alerts of combined | recall | 0.902 [0.714, 0.978] | 0.902 [0.714, 0.978] | 1.000 |
| attack-type majority (dev), on the 200 alerts of combined | f1 | 0.771 [0.507, 0.881] | 0.771 [0.507, 0.881] | 1.000 |
| attack-type majority (dev), on the 200 alerts of combined | mcc | 0.714 [0.426, 0.829] | 0.714 [0.426, 0.829] | 1.000 |
| attack-type majority (dev), on the 200 alerts of combined | missed_attack_rate | 0.098 [0.022, 0.286] | 0.098 [0.022, 0.286] | 1.000 |
| attack-type majority (dev), on the 200 alerts of combined | tp | 37 | 37 | 1.000 |
| attack-type majority (dev), on the 200 alerts of combined | fp | 18 | 18 | 1.000 |
| attack-type majority (dev), on the 200 alerts of combined | fn | 4 | 4 | 1.000 |
| attack-type majority (dev), on the 200 alerts of combined | tn | 141 | 141 | 1.000 |
| always-attack | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack | accuracy | 0.224 [0.104, 0.509] | 0.224 [0.104, 0.509] | 1.000 |
| always-attack | balanced_accuracy | 0.500 [0.500, 0.500] | 0.500 [0.500, 0.500] | 1.000 |
| always-attack | precision | 0.224 [0.104, 0.509] | 0.224 [0.104, 0.509] | 1.000 |
| always-attack | recall | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| always-attack | f1 | 0.366 [0.189, 0.675] | 0.366 [0.189, 0.675] | 1.000 |
| always-attack | mcc | n/a | n/a | 1.000 |
| always-attack | missed_attack_rate | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 1.000 |
| always-attack | tp | 1311 | 1311 | 1.000 |
| always-attack | fp | 4550 | 4550 | 1.000 |
| always-attack | fn | 0 | 0 | 1.000 |
| always-attack | tn | 0 | 0 | 1.000 |
| attack-type majority (dev) | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| attack-type majority (dev) | accuracy | 0.882 [0.729, 0.936] | 0.882 [0.729, 0.936] | 1.000 |
| attack-type majority (dev) | balanced_accuracy | 0.865 [0.715, 0.910] | 0.865 [0.715, 0.910] | 1.000 |
| attack-type majority (dev) | precision | 0.699 [0.505, 0.828] | 0.699 [0.505, 0.828] | 1.000 |
| attack-type majority (dev) | recall | 0.832 [0.668, 0.915] | 0.832 [0.668, 0.915] | 1.000 |
| attack-type majority (dev) | f1 | 0.760 [0.582, 0.858] | 0.760 [0.582, 0.858] | 1.000 |
| attack-type majority (dev) | mcc | 0.687 [0.438, 0.795] | 0.687 [0.438, 0.795] | 1.000 |
| attack-type majority (dev) | missed_attack_rate | 0.168 [0.085, 0.332] | 0.168 [0.085, 0.332] | 1.000 |
| attack-type majority (dev) | tp | 1091 | 1091 | 1.000 |
| attack-type majority (dev) | fp | 469 | 469 | 1.000 |
| attack-type majority (dev) | fn | 220 | 220 | 1.000 |
| attack-type majority (dev) | tn | 4081 | 4081 | 1.000 |
| published 16-LLM average | recall | 0.797 (different split) | n/a | n/a |
| published 16-LLM average | false_positive_rate | 0.441 (different split) | n/a | n/a |
| published 16-LLM average | f1 | 0.709 (different split) | n/a | n/a |

### windows (DEV)


| Method | Metric | Decided [95% interval] | Strict [95% interval] | Coverage |
| --- | --- | --- | --- | --- |
| rule | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| rule | accuracy | 0.400 [0.182, 1.000] | 0.400 [0.182, 1.000] | 1.000 |
| rule | balanced_accuracy | 0.500 [0.500, 0.500] | 0.500 [0.500, 0.500] | 1.000 |
| rule | precision | 0.400 [0.182, 1.000] | 0.400 [0.182, 1.000] | 1.000 |
| rule | recall | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| rule | f1 | 0.571 [0.308, 1.000] | 0.571 [0.308, 1.000] | 1.000 |
| rule | mcc | n/a | n/a | 1.000 |
| rule | missed_attack_rate | 0.000 [0.000, 0.000] | 0.000 [0.000, 0.000] | 1.000 |
| rule | tp | 30 | 30 | 1.000 |
| rule | fp | 45 | 45 | 1.000 |
| rule | fn | 0 | 0 | 1.000 |
| rule | tn | 0 | 0 | 1.000 |
| novelty | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| novelty | accuracy | 0.733 [0.456, 0.947] | 0.733 [0.456, 0.947] | 1.000 |
| novelty | balanced_accuracy | 0.756 [0.486, 0.947] | 0.756 [0.486, 0.947] | 1.000 |
| novelty | precision | 0.619 [0.303, 1.000] | 0.619 [0.303, 1.000] | 1.000 |
| novelty | recall | 0.867 [0.680, 1.000] | 0.867 [0.680, 1.000] | 1.000 |
| novelty | f1 | 0.722 [0.441, 0.963] | 0.722 [0.441, 0.963] | 1.000 |
| novelty | mcc | 0.504 [-0.032, 0.889] | 0.504 [-0.032, 0.889] | 1.000 |
| novelty | missed_attack_rate | 0.133 [0.000, 0.320] | 0.133 [0.000, 0.320] | 1.000 |
| novelty | tp | 26 | 26 | 1.000 |
| novelty | fp | 16 | 16 | 1.000 |
| novelty | fn | 4 | 4 | 1.000 |
| novelty | tn | 29 | 29 | 1.000 |
| ml | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| ml | accuracy | 0.907 [0.774, 0.968] | 0.907 [0.774, 0.968] | 1.000 |
| ml | balanced_accuracy | 0.894 [0.796, 0.962] | 0.894 [0.796, 0.962] | 1.000 |
| ml | precision | 0.926 [0.760, 1.000] | 0.926 [0.760, 1.000] | 1.000 |
| ml | recall | 0.833 [0.655, 0.947] | 0.833 [0.655, 0.947] | 1.000 |
| ml | f1 | 0.877 [0.739, 0.961] | 0.877 [0.739, 0.961] | 1.000 |
| ml | mcc | 0.805 [0.613, 0.931] | 0.805 [0.613, 0.931] | 1.000 |
| ml | missed_attack_rate | 0.167 [0.053, 0.345] | 0.167 [0.053, 0.345] | 1.000 |
| ml | tp | 25 | 25 | 1.000 |
| ml | fp | 2 | 2 | 1.000 |
| ml | fn | 5 | 5 | 1.000 |
| ml | tn | 43 | 43 | 1.000 |
| agents-blind | coverage | 0.547 [0.429, 0.667] | 0.547 [0.429, 0.667] | 0.547 |
| agents-blind | accuracy | 0.390 [0.153, 1.000] | 0.213 [0.079, 0.611] | 0.547 |
| agents-blind | balanced_accuracy | 0.500 [0.500, 0.500] | 0.267 [0.163, 0.360] | 0.547 |
| agents-blind | precision | 0.390 [0.153, 1.000] | 0.262 [0.091, 1.000] | 0.547 |
| agents-blind | recall | 1.000 [1.000, 1.000] | 0.533 [0.320, 0.714] | 0.547 |
| agents-blind | f1 | 0.561 [0.265, 1.000] | 0.352 [0.146, 0.759] | 0.547 |
| agents-blind | mcc | n/a | -0.587 [-0.767, -0.394] | 0.547 |
| agents-blind | missed_attack_rate | 0.000 [0.000, 0.000] | 0.467 [0.286, 0.680] | 0.547 |
| agents-blind | tp | 16 | 16 | 0.547 |
| agents-blind | fp | 25 | 45 | 0.547 |
| agents-blind | fn | 0 | 14 | 0.547 |
| agents-blind | tn | 0 | 0 | 0.547 |
| agents-informed | coverage | 0.400 [0.257, 0.500] | 0.400 [0.257, 0.500] | 0.400 |
| agents-informed | accuracy | 0.300 [0.106, 1.000] | 0.120 [0.041, 0.361] | 0.400 |
| agents-informed | balanced_accuracy | 0.500 [0.500, 0.500] | 0.150 [0.074, 0.242] | 0.400 |
| agents-informed | precision | 0.300 [0.106, 1.000] | 0.167 [0.053, 1.000] | 0.400 |
| agents-informed | recall | 1.000 [1.000, 1.000] | 0.300 [0.148, 0.485] | 0.400 |
| agents-informed | f1 | 0.462 [0.192, 1.000] | 0.214 [0.078, 0.531] | 0.400 |
| agents-informed | mcc | n/a | -0.764 [-0.892, -0.588] | 0.400 |
| agents-informed | missed_attack_rate | 0.000 [0.000, 0.000] | 0.700 [0.515, 0.852] | 0.400 |
| agents-informed | tp | 9 | 9 | 0.400 |
| agents-informed | fp | 21 | 45 | 0.400 |
| agents-informed | fn | 0 | 21 | 0.400 |
| agents-informed | tn | 0 | 0 | 0.400 |
| hybrid-informed | coverage | 0.453 [0.300, 0.889] | 0.453 [0.300, 0.889] | 0.453 |
| hybrid-informed | accuracy | 0.735 [0.439, 1.000] | 0.333 [0.136, 0.889] | 0.453 |
| hybrid-informed | balanced_accuracy | 0.500 [0.500, 0.500] | 0.417 [0.327, 0.473] | 0.453 |
| hybrid-informed | precision | 0.735 [0.439, 1.000] | 0.357 [0.146, 1.000] | 0.453 |
| hybrid-informed | recall | 1.000 [1.000, 1.000] | 0.833 [0.655, 0.947] | 0.453 |
| hybrid-informed | f1 | 0.847 [0.610, 1.000] | 0.500 [0.239, 0.941] | 0.453 |
| hybrid-informed | mcc | n/a | -0.327 [-0.515, -0.164] | 0.453 |
| hybrid-informed | missed_attack_rate | 0.000 [0.000, 0.000] | 0.167 [0.053, 0.345] | 0.453 |
| hybrid-informed | tp | 25 | 25 | 0.453 |
| hybrid-informed | fp | 9 | 45 | 0.453 |
| hybrid-informed | fn | 0 | 5 | 0.453 |
| hybrid-informed | tn | 0 | 0 | 0.453 |
| triage | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| triage | accuracy | 0.920 [0.836, 0.968] | 0.920 [0.836, 0.968] | 1.000 |
| triage | balanced_accuracy | 0.917 [0.839, 0.967] | 0.917 [0.839, 0.967] | 1.000 |
| triage | precision | 0.900 [0.739, 1.000] | 0.900 [0.739, 1.000] | 1.000 |
| triage | recall | 0.900 [0.769, 1.000] | 0.900 [0.769, 1.000] | 1.000 |
| triage | f1 | 0.900 [0.784, 0.973] | 0.900 [0.784, 0.973] | 1.000 |
| triage | mcc | 0.833 [0.679, 0.929] | 0.833 [0.679, 0.929] | 1.000 |
| triage | missed_attack_rate | 0.100 [0.000, 0.231] | 0.100 [0.000, 0.231] | 1.000 |
| triage | tp | 27 | 27 | 1.000 |
| triage | fp | 3 | 3 | 1.000 |
| triage | fn | 3 | 3 | 1.000 |
| triage | tn | 42 | 42 | 1.000 |
| combined | coverage | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 |
| combined | accuracy | 0.933 [0.877, 1.000] | 0.933 [0.877, 1.000] | 1.000 |
| combined | balanced_accuracy | 0.939 [0.880, 0.981] | 0.939 [0.880, 0.981] | 1.000 |
| combined | precision | 0.879 [0.684, 1.000] | 0.879 [0.684, 1.000] | 1.000 |
| combined | recall | 0.967 [0.889, 1.000] | 0.967 [0.889, 1.000] | 1.000 |
| combined | f1 | 0.921 [0.800, 1.000] | 0.921 [0.800, 1.000] | 1.000 |
| combined | mcc | 0.866 [0.735, 0.966] | 0.866 [0.735, 0.966] | 1.000 |
| combined | missed_attack_rate | 0.033 [0.000, 0.111] | 0.033 [0.000, 0.111] | 1.000 |
| combined | tp | 29 | 29 | 1.000 |
| combined | fp | 4 | 4 | 1.000 |
| combined | fn | 1 | 1 | 1.000 |
| combined | tn | 41 | 41 | 1.000 |

### Ablations (DEV)

`with`: the method as it is. `without`: the named part removed, on the same alerts. The `ml` arms are grouped cross-validation at the classifier's own threshold, uncalibrated: compare them with each other, not with the `ml` rows above.

| Ablation | Suite | Method | Alerts | F1 decided with | F1 decided without | F1 strict with | F1 strict without | Coverage with | Coverage without |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| no typed facts | real_alerts | ml | 5861 of 5861 | 0.800 [0.687, 0.868] | 0.683 [0.516, 0.798] | 0.800 [0.687, 0.868] | 0.683 [0.516, 0.798] | 1.000 | 1.000 |
| no typed facts | windows | ml | 75 of 75 | 0.873 [0.743, 0.951] | 0.815 [0.651, 0.918] | 0.873 [0.743, 0.951] | 0.815 [0.651, 0.918] | 1.000 | 1.000 |
| no typed facts | - | agents | not run: needs an agent run | - | - | - | - | - | - |
| no challenger | real_alerts | agents-blind | 200 of 5861 | 0.850 [0.545, 0.967] | 0.850 [0.545, 0.967] | 0.157 [0.038, 0.367] | 0.157 [0.038, 0.367] | 0.115 | 0.115 |
| no challenger | windows | agents-blind | 75 of 75 | 0.561 [0.265, 1.000] | 0.350 [0.108, 1.000] | 0.352 [0.146, 0.759] | 0.171 [0.052, 0.462] | 0.547 | 0.440 |
| no ML evidence | real_alerts | agents-informed | 153 of 5861 | 0.800 [0.444, 0.957] | 0.882 [0.571, 1.000] | 0.189 [0.047, 0.443] | 0.179 [0.038, 0.422] | 0.157 | 0.124 |
| no ML evidence | windows | agents-informed | 75 of 75 | 0.462 [0.192, 1.000] | 0.561 [0.265, 1.000] | 0.214 [0.078, 0.531] | 0.352 [0.146, 0.759] | 0.400 | 0.547 |

## Forced re-runs


| At | Suite | Method | Mode | Split |
| --- | --- | --- | --- | --- |
| 2026-12-24T05:29:05.889001+00:00 | real_alerts | agents | informed | test |
| 2026-12-24T00:54:34.354671+00:00 | real_web | ml | - | test_real |
| 2026-12-24T06:38:13.967545+00:00 | real_web | ml | - | test_real |

## Warnings

none
