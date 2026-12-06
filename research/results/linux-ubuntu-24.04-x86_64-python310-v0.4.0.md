# Cyphra benchmark analysis

Source commit: `88e4bddca8d3c2655d1790221d6360be90f147bf`

All values are generated from the raw JSON; latency is microseconds.

| Operation | Payload | Mode | p50 | p95 | p99 | Wire bytes | Expansion | Bootstrap 95% CI for p50 |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |
| encrypt | 1 | x25519-only | 114.170 | 124.255 | 149.332 | 255 | 255.0 | [114.119, 114.219] |
| encrypt | 1 | mlkem-768-only | 121.092 | 130.897 | 156.045 | 1311 | 1311.0 | [121.033, 121.143] |
| encrypt | 1 | pynacl-sealedbox-ed25519 | 88.975 | 97.447 | 123.777 | 211 | 211.0 | [88.944, 89.024] |
| encrypt | 1 | x25519-mlkem-768-hybrid | 403.624 | 434.577 | 642.018 | 1519 | 1519.0 | [402.256, 404.762] |
| encrypt | 256 | x25519-only | 114.891 | 125.296 | 153.307 | 510 | 1.992188 | [114.831, 114.941] |
| encrypt | 256 | mlkem-768-only | 121.843 | 131.959 | 151.408 | 1566 | 6.117188 | [121.774, 121.894] |
| encrypt | 256 | pynacl-sealedbox-ed25519 | 90.096 | 98.258 | 110.437 | 466 | 1.820312 | [90.066, 90.136] |
| encrypt | 256 | x25519-mlkem-768-hybrid | 403.995 | 436.950 | 621.048 | 1774 | 6.929688 | [402.482, 405.358] |
| encrypt | 4096 | x25519-only | 124.805 | 147.180 | 201.190 | 4350 | 1.062012 | [124.731, 124.895] |
| encrypt | 4096 | mlkem-768-only | 131.529 | 141.764 | 167.458 | 5406 | 1.319824 | [131.479, 131.609] |
| encrypt | 4096 | pynacl-sealedbox-ed25519 | 101.923 | 110.657 | 133.853 | 4306 | 1.05127 | [101.883, 101.973] |
| encrypt | 4096 | x25519-mlkem-768-hybrid | 416.949 | 517.747 | 665.738 | 5614 | 1.370605 | [415.516, 418.319] |
| encrypt | 65536 | x25519-only | 278.734 | 299.138 | 400.734 | 65790 | 1.003876 | [278.413, 279.080] |
| encrypt | 65536 | mlkem-768-only | 284.900 | 298.501 | 326.684 | 66846 | 1.019989 | [284.699, 285.166] |
| encrypt | 65536 | pynacl-sealedbox-ed25519 | 285.691 | 297.795 | 319.313 | 65746 | 1.003204 | [285.466, 285.982] |
| encrypt | 65536 | x25519-mlkem-768-hybrid | 584.557 | 616.772 | 878.168 | 67054 | 1.023163 | [584.060, 585.063] |
| encrypt | 1048576 | x25519-only | 3956.601 | 4077.656 | 4528.232 | 1048830 | 1.000242 | [3953.948, 3959.330] |
| encrypt | 1048576 | mlkem-768-only | 4018.261 | 4142.263 | 4447.487 | 1049886 | 1.001249 | [4014.443, 4021.206] |
| encrypt | 1048576 | pynacl-sealedbox-ed25519 | 4127.350 | 4215.718 | 4496.657 | 1048786 | 1.0002 | [4124.714, 4130.333] |
| encrypt | 1048576 | x25519-mlkem-768-hybrid | 3158.449 | 3241.582 | 3780.280 | 1050094 | 1.001448 | [3156.762, 3160.328] |
| decrypt | 1 | x25519-only | 146.167 | 156.562 | 192.418 | — | — | [146.097, 146.222] |
| decrypt | 1 | mlkem-768-only | 203.346 | 214.654 | 246.653 | — | — | [203.246, 203.447] |
| decrypt | 1 | pynacl-sealedbox-ed25519 | 142.895 | 153.532 | 199.993 | — | — | [142.845, 142.945] |
| decrypt | 1 | x25519-mlkem-768-hybrid | 477.090 | 498.053 | 535.422 | — | — | [476.183, 477.762] |
| decrypt | 256 | x25519-only | 146.344 | 156.352 | 176.512 | — | — | [146.292, 146.386] |
| decrypt | 256 | mlkem-768-only | 204.298 | 214.914 | 241.985 | — | — | [204.193, 204.398] |
| decrypt | 256 | pynacl-sealedbox-ed25519 | 143.056 | 151.949 | 166.503 | — | — | [143.020, 143.116] |
| decrypt | 256 | x25519-mlkem-768-hybrid | 477.410 | 527.192 | 757.549 | — | — | [476.593, 478.127] |
| decrypt | 4096 | x25519-only | 152.927 | 163.583 | 195.025 | — | — | [152.858, 152.988] |
| decrypt | 4096 | mlkem-768-only | 207.224 | 219.111 | 261.768 | — | — | [207.113, 207.353] |
| decrypt | 4096 | pynacl-sealedbox-ed25519 | 150.247 | 165.314 | 221.744 | — | — | [150.187, 150.317] |
| decrypt | 4096 | x25519-mlkem-768-hybrid | 485.192 | 516.872 | 721.335 | — | — | [484.200, 485.863] |
| decrypt | 65536 | x25519-only | 234.372 | 254.589 | 332.398 | — | — | [234.214, 234.575] |
| decrypt | 65536 | mlkem-768-only | 291.290 | 308.801 | 388.648 | — | — | [291.055, 291.611] |
| decrypt | 65536 | pynacl-sealedbox-ed25519 | 263.457 | 278.884 | 346.795 | — | — | [263.292, 263.683] |
| decrypt | 65536 | x25519-mlkem-768-hybrid | 577.711 | 600.818 | 655.547 | — | — | [577.160, 578.313] |
| decrypt | 1048576 | x25519-only | 2845.061 | 2996.377 | 3259.780 | — | — | [2840.135, 2851.053] |
| decrypt | 1048576 | mlkem-768-only | 2961.572 | 3079.334 | 3262.389 | — | — | [2957.573, 2966.640] |
| decrypt | 1048576 | pynacl-sealedbox-ed25519 | 2911.161 | 3045.903 | 3794.585 | — | — | [2889.972, 2922.311] |
| decrypt | 1048576 | x25519-mlkem-768-hybrid | 3689.295 | 3979.606 | 4266.888 | — | — | [3135.211, 3729.870] |

## Non-cryptographic measurements

| Benchmark | Mode | Operation | p50 | p95 | p99 | Operations | Throughput messages/s |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| primitive | production-backend | x25519_keygen | 31.948 | 32.840 | 39.670 | 10000 | — |
| primitive | production-backend | x25519_exchange | 31.958 | 32.670 | 39.620 | 10000 | — |
| primitive | production-backend | mlkem768_keygen | 56.545 | 63.326 | 71.428 | 10000 | — |
| primitive | production-backend | mlkem768_encapsulate | 70.447 | 77.657 | 88.935 | 10000 | — |
| primitive | production-backend | mlkem768_decapsulate | 87.061 | 94.773 | 110.358 | 10000 | — |
| primitive | production-backend | ed25519_sign | 31.047 | 31.577 | 38.638 | 10000 | — |
| primitive | production-backend | ed25519_verify | 103.536 | 111.157 | 121.236 | 10000 | — |
| primitive | production-backend | aes256gcm_encrypt_256_bytes | 1.553 | 1.603 | 1.702 | 10000 | — |
| primitive | production-backend | aes256gcm_decrypt_256_bytes | 0.731 | 0.781 | 0.942 | 10000 | — |
| primitive | production-backend | hkdf_sha384_64_to_32_bytes | 5.088 | 5.198 | 5.879 | 10000 | — |
| primitive | production-backend | sealed_box_parse_256_bytes | 34.472 | 36.235 | 42.885 | 10000 | — |
| primitive | production-backend | sealed_box_serialize_256_bytes | 39.370 | 42.024 | 47.832 | 10000 | — |
| primitive | production-backend | base64_encode_sealed_box | 3.526 | 3.585 | 3.836 | 10000 | — |
| primitive | production-backend | base64_decode_sealed_box | 7.882 | 8.083 | 12.078 | 10000 | — |
| transport | websocket-broker-opaque-relay | concurrent_submit_and_receive | 4438.502 | 4978.590 | 6925.079 | 10000 | 5973.223006534543 |
| sqlcipher | sqlcipher3 | insert_envelope | 272.746 | 592.274 | 3536.166 | 10000 | — |
| sqlcipher | sqlcipher3 | read_envelope | 12.739 | 13.190 | 19.600 | 10000 | — |
| sqlcipher | sqlcipher3 | reopen_close_raw_key | 4148.841 | 9750.957 | 24312.997 | 10000 | — |
| sqlcipher | sqlcipher3 | wrong_key_failure | 1148.427 | 1276.212 | 1468.143 | 10000 | — |
| argon2 | argon2id-64MiB-t3-p2 | derive_32_byte_sqlcipher_key | 89526.865 | 94280.802 | 97365.230 | 10000 | — |

## Memory

| Mode | Payload | Operations | Peak RSS bytes (sampled) | Current traced bytes | Peak traced bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| x25519-only | 256 | 10000 | 79286272 | 28 | 34015 |
| mlkem-768-only | 256 | 10000 | 79286272 | 106 | 34093 |
| pynacl-sealedbox-ed25519 | 256 | 10000 | 79286272 | 28 | 34015 |
| x25519-mlkem-768-hybrid | 256 | 10000 | 79290368 | 28 | 34015 |

RSS is sampled in one shared process, so values include prior imports and runs. They are descriptive process observations, not isolated per-mode comparisons.
