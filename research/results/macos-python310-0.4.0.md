# Cyphra benchmark analysis

Source commit: `8b0ca813d7fd2bca6c0edb100271f09ff6ad6481`

All values are generated from the raw JSON; latency is microseconds.

| Operation | Payload | Mode | p50 | p95 | p99 | Wire bytes | Expansion | Bootstrap 95% CI for p50 |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |
| encrypt | 1 | x25519-only | 53.083 | 54.625 | 61.417 | 255 | 255.0 | [52.749, 53.209] |
| encrypt | 1 | mlkem-768-only | 52.250 | 54.666 | 61.125 | 1311 | 1311.0 | [52.208, 52.333] |
| encrypt | 1 | pynacl-sealedbox-ed25519 | 498.625 | 517.752 | 529.042 | 211 | 211.0 | [498.540, 498.770] |
| encrypt | 1 | x25519-mlkem-768-hybrid | 158.792 | 166.127 | 182.166 | 1519 | 1519.0 | [158.749, 158.875] |
| encrypt | 256 | x25519-only | 53.667 | 54.960 | 62.126 | 510 | 1.992188 | [53.625, 53.667] |
| encrypt | 256 | mlkem-768-only | 52.667 | 54.877 | 61.917 | 1566 | 6.117188 | [52.625, 52.791] |
| encrypt | 256 | pynacl-sealedbox-ed25519 | 501.917 | 523.916 | 534.334 | 466 | 1.820312 | [501.792, 502.083] |
| encrypt | 256 | x25519-mlkem-768-hybrid | 159.250 | 165.250 | 178.084 | 1774 | 6.929688 | [159.208, 159.292] |
| encrypt | 4096 | x25519-only | 58.542 | 61.250 | 69.043 | 4350 | 1.062012 | [58.542, 58.583] |
| encrypt | 4096 | mlkem-768-only | 57.458 | 60.544 | 67.208 | 5406 | 1.319824 | [57.417, 57.500] |
| encrypt | 4096 | pynacl-sealedbox-ed25519 | 548.625 | 569.041 | 580.625 | 4306 | 1.05127 | [548.333, 549.105] |
| encrypt | 4096 | x25519-mlkem-768-hybrid | 164.583 | 173.416 | 186.834 | 5614 | 1.370605 | [164.540, 164.646] |
| encrypt | 65536 | x25519-only | 129.791 | 137.584 | 146.585 | 65790 | 1.003876 | [129.709, 129.875] |
| encrypt | 65536 | mlkem-768-only | 143.250 | 151.708 | 162.541 | 66846 | 1.019989 | [143.041, 143.500] |
| encrypt | 65536 | pynacl-sealedbox-ed25519 | 1331.083 | 1361.586 | 1394.795 | 65746 | 1.003204 | [1329.665, 1332.396] |
| encrypt | 65536 | x25519-mlkem-768-hybrid | 257.500 | 272.333 | 283.917 | 67054 | 1.023163 | [249.479, 262.500] |
| encrypt | 1048576 | x25519-only | 1332.625 | 1369.794 | 1395.542 | 1048830 | 1.000242 | [1331.349, 1333.899] |
| encrypt | 1048576 | mlkem-768-only | 1348.250 | 1386.792 | 1405.294 | 1049886 | 1.001249 | [1346.746, 1349.606] |
| encrypt | 1048576 | pynacl-sealedbox-ed25519 | 13550.980 | 13758.086 | 14209.351 | 1048786 | 1.0002 | [13542.807, 13559.907] |
| encrypt | 1048576 | x25519-mlkem-768-hybrid | 1560.500 | 1634.625 | 1666.085 | 1050094 | 1.001448 | [1558.875, 1562.106] |
| decrypt | 1 | x25519-only | 54.042 | 56.417 | 62.167 | — | — | [54.042, 54.083] |
| decrypt | 1 | mlkem-768-only | 73.583 | 76.458 | 84.458 | — | — | [73.583, 73.584] |
| decrypt | 1 | pynacl-sealedbox-ed25519 | 397.333 | 413.502 | 422.792 | — | — | [396.958, 398.333] |
| decrypt | 1 | x25519-mlkem-768-hybrid | 175.958 | 181.794 | 194.628 | — | — | [175.895, 176.021] |
| decrypt | 256 | x25519-only | 53.875 | 55.585 | 63.333 | — | — | [53.875, 53.875] |
| decrypt | 256 | mlkem-768-only | 73.834 | 76.709 | 84.376 | — | — | [73.833, 73.875] |
| decrypt | 256 | pynacl-sealedbox-ed25519 | 400.833 | 415.792 | 425.668 | — | — | [400.687, 401.418] |
| decrypt | 256 | x25519-mlkem-768-hybrid | 175.375 | 185.458 | 197.833 | — | — | [175.333, 175.458] |
| decrypt | 4096 | x25519-only | 56.708 | 59.375 | 178.125 | — | — | [56.625, 57.167] |
| decrypt | 4096 | mlkem-768-only | 76.458 | 79.333 | 87.460 | — | — | [76.417, 76.458] |
| decrypt | 4096 | pynacl-sealedbox-ed25519 | 448.125 | 461.916 | 471.960 | — | — | [447.164, 448.562] |
| decrypt | 4096 | x25519-mlkem-768-hybrid | 178.875 | 187.208 | 199.459 | — | — | [178.833, 178.958] |
| decrypt | 65536 | x25519-only | 98.083 | 103.000 | 112.209 | — | — | [97.749, 98.522] |
| decrypt | 65536 | mlkem-768-only | 122.334 | 136.666 | 150.087 | — | — | [122.083, 122.855] |
| decrypt | 65536 | pynacl-sealedbox-ed25519 | 1188.042 | 1212.835 | 1225.333 | — | — | [1187.040, 1189.104] |
| decrypt | 65536 | x25519-mlkem-768-hybrid | 230.917 | 250.666 | 260.000 | — | — | [230.416, 231.521] |
| decrypt | 1048576 | x25519-only | 761.250 | 792.375 | 811.333 | — | — | [760.289, 762.440] |
| decrypt | 1048576 | mlkem-768-only | 790.166 | 820.541 | 838.752 | — | — | [788.603, 791.958] |
| decrypt | 1048576 | pynacl-sealedbox-ed25519 | 12887.375 | 13083.045 | 13260.375 | — | — | [12879.999, 12895.522] |
| decrypt | 1048576 | x25519-mlkem-768-hybrid | 1015.875 | 1079.131 | 1149.921 | — | — | [1014.061, 1017.439] |

## Non-cryptographic measurements

| Benchmark | Mode | Operation | p50 | p95 | p99 | Operations | Throughput messages/s |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| primitive | production-backend | x25519_keygen | 13.250 | 13.375 | 13.500 | 10000 | — |
| primitive | production-backend | x25519_exchange | 15.750 | 15.875 | 16.042 | 10000 | — |
| primitive | production-backend | mlkem768_keygen | 23.333 | 23.708 | 26.500 | 10000 | — |
| primitive | production-backend | mlkem768_encapsulate | 27.792 | 28.167 | 32.625 | 10000 | — |
| primitive | production-backend | mlkem768_decapsulate | 34.416 | 34.750 | 40.250 | 10000 | — |
| primitive | production-backend | ed25519_sign | 13.125 | 13.250 | 13.375 | 10000 | — |
| primitive | production-backend | ed25519_verify | 34.292 | 34.500 | 40.000 | 10000 | — |
| primitive | production-backend | aes256gcm_encrypt_256_bytes | 1.084 | 1.167 | 1.708 | 10000 | — |
| primitive | production-backend | aes256gcm_decrypt_256_bytes | 0.375 | 0.375 | 0.417 | 10000 | — |
| primitive | production-backend | hkdf_sha384_64_to_32_bytes | 3.000 | 3.125 | 3.291 | 10000 | — |
| primitive | production-backend | sealed_box_parse_256_bytes | 15.875 | 17.125 | 20.458 | 10000 | — |
| primitive | production-backend | sealed_box_serialize_256_bytes | 18.250 | 19.750 | 23.626 | 10000 | — |
| primitive | production-backend | base64_encode_sealed_box | 1.917 | 2.084 | 2.125 | 10000 | — |
| primitive | production-backend | base64_decode_sealed_box | 6.541 | 6.625 | 6.708 | 10000 | — |
| transport | websocket-broker-opaque-relay | concurrent_submit_and_receive | 2056.501 | 2295.177 | 2406.598 | 10000 | 12828.31534728476 |
| sqlcipher | sqlcipher3 | insert_envelope | 75.458 | 104.936 | 122.711 | 10000 | — |
| sqlcipher | sqlcipher3 | read_envelope | 3.917 | 5.167 | 5.750 | 10000 | — |
| sqlcipher | sqlcipher3 | reopen_close_raw_key | 816.625 | 1029.517 | 1294.665 | 10000 | — |
| sqlcipher | sqlcipher3 | wrong_key_failure | 239.000 | 253.916 | 271.670 | 10000 | — |
| argon2 | argon2id-64MiB-t3-p2 | derive_32_byte_sqlcipher_key | 74480.521 | 82172.650 | 123924.006 | 10000 | — |

## Memory

| Mode | Payload | Operations | Peak RSS bytes (sampled) | Current traced bytes | Peak traced bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| x25519-only | 256 | 10000 | 111853568 | 1096 | 3529 |
| mlkem-768-only | 256 | 10000 | 111853568 | 28 | 5589 |
| pynacl-sealedbox-ed25519 | 256 | 10000 | 111853568 | 28 | 2060 |
| x25519-mlkem-768-hybrid | 256 | 10000 | 111853568 | 28 | 8108 |

RSS is sampled in one shared process, so values include prior imports and runs. They are descriptive process observations, not isolated per-mode comparisons.
