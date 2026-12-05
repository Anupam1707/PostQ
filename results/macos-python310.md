# Cyphra benchmark analysis

Source commit: `307692235fcdce6ad7fbb724526908b17e27eb2e`

All values are generated from the raw JSON; latency is microseconds.

| Operation | Payload | Mode | p50 | p95 | p99 | Bootstrap 95% CI for p50 |
| --- | ---: | --- | ---: | ---: | ---: | --- |
| encrypt | 1 | x25519-only | 37.458 | 37.959 | 44.584 | [37.458, 37.458] |
| encrypt | 1 | mlkem-768-only | 34.500 | 35.750 | 41.291 | [34.500, 34.541] |
| encrypt | 1 | x25519-mlkem-768-hybrid | 253.917 | 345.004 | 669.818 | [253.041, 255.751] |
| encrypt | 256 | x25519-only | 37.542 | 40.292 | 46.793 | [37.541, 37.542] |
| encrypt | 256 | mlkem-768-only | 34.541 | 37.542 | 44.625 | [34.500, 34.542] |
| encrypt | 256 | x25519-mlkem-768-hybrid | 249.125 | 316.973 | 638.927 | [248.290, 250.982] |
| encrypt | 4096 | x25519-only | 38.083 | 38.667 | 45.000 | [38.042, 38.083] |
| encrypt | 4096 | mlkem-768-only | 34.875 | 36.750 | 44.417 | [34.875, 34.916] |
| encrypt | 4096 | x25519-mlkem-768-hybrid | 264.416 | 302.625 | 518.405 | [263.687, 265.147] |
| encrypt | 65536 | x25519-only | 44.875 | 47.586 | 55.250 | [44.875, 44.916] |
| encrypt | 65536 | mlkem-768-only | 41.708 | 43.044 | 50.042 | [41.667, 41.708] |
| encrypt | 65536 | x25519-mlkem-768-hybrid | 551.958 | 665.671 | 1168.565 | [547.269, 554.732] |
| encrypt | 1048576 | x25519-only | 146.292 | 153.875 | 167.292 | [146.250, 146.375] |
| encrypt | 1048576 | mlkem-768-only | 153.958 | 253.716 | 364.379 | [153.792, 154.125] |
| encrypt | 1048576 | x25519-mlkem-768-hybrid | 4903.646 | 5940.869 | 7409.203 | [4880.768, 4937.027] |
| decrypt | 1 | x25519-only | 20.042 | 20.250 | 23.875 | [20.042, 20.042] |
| decrypt | 1 | mlkem-768-only | 39.000 | 40.042 | 46.958 | [38.958, 39.000] |
| decrypt | 1 | x25519-mlkem-768-hybrid | 266.333 | 357.254 | 744.770 | [266.039, 266.708] |
| decrypt | 256 | x25519-only | 20.125 | 20.625 | 27.125 | [20.084, 20.125] |
| decrypt | 256 | mlkem-768-only | 39.041 | 45.583 | 84.880 | [39.000, 39.042] |
| decrypt | 256 | x25519-mlkem-768-hybrid | 248.042 | 276.335 | 358.092 | [247.770, 248.548] |
| decrypt | 4096 | x25519-only | 20.583 | 21.667 | 27.543 | [20.583, 20.584] |
| decrypt | 4096 | mlkem-768-only | 39.459 | 40.250 | 46.542 | [39.458, 39.500] |
| decrypt | 4096 | x25519-mlkem-768-hybrid | 265.959 | 319.468 | 642.778 | [265.625, 266.356] |
| decrypt | 65536 | x25519-only | 27.000 | 27.417 | 33.209 | [27.000, 27.041] |
| decrypt | 65536 | mlkem-768-only | 46.083 | 67.111 | 121.919 | [46.042, 46.084] |
| decrypt | 65536 | x25519-mlkem-768-hybrid | 546.417 | 611.554 | 759.595 | [545.123, 547.354] |
| decrypt | 1048576 | x25519-only | 126.750 | 132.377 | 143.584 | [126.709, 126.791] |
| decrypt | 1048576 | mlkem-768-only | 153.333 | 218.669 | 353.513 | [151.997, 155.731] |
| decrypt | 1048576 | x25519-mlkem-768-hybrid | 5439.499 | 6786.804 | 9189.800 | [5401.271, 5477.633] |

## Non-cryptographic measurements

| Benchmark | Mode | Operation | p50 | p95 | p99 | Operations |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| transport | websocket-broker-opaque-relay | concurrent_submit_and_receive | 2074.208 | 2369.343 | 2912.519 | 10000 |
| sqlcipher | sqlcipher3 | insert_envelope | 101.209 | 165.677 | 370.988 | 10000 |
| sqlcipher | sqlcipher3 | read_envelope | 63381.916 | 71646.550 | 80343.430 | 10000 |
| sqlcipher | sqlcipher3 | reopen_close_raw_key | 686.312 | 911.127 | 1142.043 | 10000 |
| sqlcipher | sqlcipher3 | wrong_key_failure | 231.500 | 275.256 | 493.810 | 10000 |
| argon2 | argon2id-64MiB-t3-p2 | derive_32_byte_sqlcipher_key | 51001.105 | 64400.353 | 75896.769 | 10000 |

## Memory

| Mode | Payload | Operations | Current traced bytes | Peak traced bytes |
| --- | ---: | ---: | ---: | ---: |
| x25519-only | 256 | 10000 | 28 | 1237 |
| mlkem-768-only | 256 | 10000 | 28 | 2334 |
| x25519-mlkem-768-hybrid | 256 | 10000 | 28 | 12598 |
