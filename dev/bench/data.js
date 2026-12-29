window.BENCHMARK_DATA = {
  "lastUpdate": 1798560500660,
  "repoUrl": "https://github.com/sheeki03/tirith",
  "entries": {
    "tirith benchmarks": [
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b0ebf00c77928b59b49e21ed29c1746f0c568a54",
          "message": "Merge pull request #150 from sheeki03/security/dba-ossf-parser-confidence\n\nDB-A: parse OpenSSF malicious-package indicators and fix MAL-* confidence (no format change)",
          "timestamp": "2026-08-12T15:25:09+05:30",
          "tree_id": "583687783154b6b96c00c2e364754a630e75666f",
          "url": "https://github.com/sheeki03/tirith/commit/b0ebf00c77928b59b49e21ed29c1746f0c568a54"
        },
        "date": 1786528761950,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 458,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 132,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 34530,
            "range": "± 331",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 246160,
            "range": "± 1705",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 213741,
            "range": "± 2829",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 199624,
            "range": "± 7501",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 24610,
            "range": "± 154",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 77,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 96,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "d54ec01f4bb3a96a6ec4c96eb31dd1623f4167c0",
          "message": "Merge pull request #151 from sheeki03/security/a1-package-requirement-model\n\nA1: VersionIntent and constraint-aware package threat assessment",
          "timestamp": "2026-08-12T17:08:29+05:30",
          "tree_id": "e9c585066e052edcdf11010f2e8271e5b7e68ac1",
          "url": "https://github.com/sheeki03/tirith/commit/d54ec01f4bb3a96a6ec4c96eb31dd1623f4167c0"
        },
        "date": 1786534917163,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 445,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 133,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 40594,
            "range": "± 395",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 248840,
            "range": "± 3141",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 218292,
            "range": "± 1474",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 194256,
            "range": "± 1328",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 26385,
            "range": "± 56",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 79,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 92,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "52039e6e91de367d5aee9abbe79f0df1f723fc7b",
          "message": "Merge pull request #152 from sheeki03/security/a2-scan-outcome-coverage-classification\n\nA2: typed scan outcomes, coverage gaps, and file classification",
          "timestamp": "2026-08-12T17:13:58+05:30",
          "tree_id": "422399acb10b9fd3cf9db7aa58b775c93ba83a68",
          "url": "https://github.com/sheeki03/tirith/commit/52039e6e91de367d5aee9abbe79f0df1f723fc7b"
        },
        "date": 1786535227685,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 482,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 135,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 34127,
            "range": "± 1369",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 247333,
            "range": "± 2343",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 216308,
            "range": "± 2385",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 201252,
            "range": "± 1487",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 24865,
            "range": "± 340",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 77,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 93,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a88c743f8aee8c22336e102dda4d4c244b3ac07b",
          "message": "Merge pull request #154 from sheeki03/security/a4-hardened-wheel-reader\n\nA4: hardened streaming wheel reader with structural-violation rejection",
          "timestamp": "2026-08-12T17:16:36+05:30",
          "tree_id": "77c7bdf254a8b53421b103a69761459dad25f56a",
          "url": "https://github.com/sheeki03/tirith/commit/a88c743f8aee8c22336e102dda4d4c244b3ac07b"
        },
        "date": 1786535355537,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 205,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 66,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 27272,
            "range": "± 1398",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 156631,
            "range": "± 4499",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 134550,
            "range": "± 2464",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 121582,
            "range": "± 1697",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 13779,
            "range": "± 546",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 36,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 41,
            "range": "± 1",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "62dc3393eb897986359e01e0588c936ff3b6a052",
          "message": "Merge pull request #155 from sheeki03/security/b5-wheel-installed-record\n\nB5: wheel and installed RECORD integrity with ownership index",
          "timestamp": "2026-08-12T17:17:56+05:30",
          "tree_id": "eccd87821e022e49792cbcf2079420f57bdee101",
          "url": "https://github.com/sheeki03/tirith/commit/62dc3393eb897986359e01e0588c936ff3b6a052"
        },
        "date": 1786535431568,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 204,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 65,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 26099,
            "range": "± 246",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 151528,
            "range": "± 2138",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 130839,
            "range": "± 1615",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 126628,
            "range": "± 1936",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 13469,
            "range": "± 125",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 37,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 39,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "0df4fbb258252a8c90deebf91318cb3cb0a55ac7",
          "message": "Merge pull request #156 from sheeki03/security/b6-python-startup-execution\n\nB6: Python startup-hook execution analyzer (pth / start / sitecustomize)",
          "timestamp": "2026-08-12T17:20:33+05:30",
          "tree_id": "c60b9c61bffe9bd62480faf50d88fe7046ecb988",
          "url": "https://github.com/sheeki03/tirith/commit/0df4fbb258252a8c90deebf91318cb3cb0a55ac7"
        },
        "date": 1786535632259,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 472,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 134,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 33607,
            "range": "± 811",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 245041,
            "range": "± 5863",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 210073,
            "range": "± 1539",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 198504,
            "range": "± 1060",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 25031,
            "range": "± 148",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 77,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 93,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b59213fbb1846ad4f2c70edce14ea3411016f412",
          "message": "Merge pull request #157 from sheeki03/security/b7-native-triage\n\nB7: native binary triage and import-execution-chain correlation",
          "timestamp": "2026-08-12T17:21:45+05:30",
          "tree_id": "7f17b1a6dc649edfc141c98f301cc24f4d91ae4e",
          "url": "https://github.com/sheeki03/tirith/commit/b59213fbb1846ad4f2c70edce14ea3411016f412"
        },
        "date": 1786535696891,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 510,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 134,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 34757,
            "range": "± 485",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 248994,
            "range": "± 2253",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 211645,
            "range": "± 2241",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 201516,
            "range": "± 1296",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 24415,
            "range": "± 68",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 77,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 93,
            "range": "± 1",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "52511f5619f57f06efcdb0f4d1b5d6fa358cf030",
          "message": "Merge pull request #159 from sheeki03/security/b8-product-wiring-artifact-set\n\nB8: wire artifact inspection into scan and package inspect, with artifact-set cross-distribution correlation",
          "timestamp": "2026-08-12T17:23:01+05:30",
          "tree_id": "4986907b986f5376fde20746b7580ab5018782f8",
          "url": "https://github.com/sheeki03/tirith/commit/52511f5619f57f06efcdb0f4d1b5d6fa358cf030"
        },
        "date": 1786535775514,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 249,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 88,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 15029,
            "range": "± 439",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 149858,
            "range": "± 6666",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 127778,
            "range": "± 4495",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 119111,
            "range": "± 4768",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 18915,
            "range": "± 753",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 68,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 80,
            "range": "± 5",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a0def1cb36f44a2e253b9d9a5f3100971f109ce5",
          "message": "Merge PR #160: DB-B v2 binary format and dual-manifest updater\n\nDB-B: v2 binary format with artifact/file-hash indices, dual-format writer, and dual-manifest updater",
          "timestamp": "2026-08-12T18:00:47+05:30",
          "tree_id": "e878c75b1c79c19dc1eaecc78a6feee4657decf4",
          "url": "https://github.com/sheeki03/tirith/commit/a0def1cb36f44a2e253b9d9a5f3100971f109ce5"
        },
        "date": 1786538031224,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 495,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 136,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 34439,
            "range": "± 1350",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 244902,
            "range": "± 1846",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 211474,
            "range": "± 1745",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 197506,
            "range": "± 675",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 24184,
            "range": "± 1069",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 70,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 91,
            "range": "± 1",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "bf14ac2404e6712ac24eb08419e7ec14a21f2b0f",
          "message": "Merge PR #161: DB-C staged rollout and cutover gating\n\nDB-C: v2 staged rollout runbook and non-telemetry cutover gating",
          "timestamp": "2026-08-12T18:01:25+05:30",
          "tree_id": "77902699c40d3ff6f19e62667c2f36d48f959db1",
          "url": "https://github.com/sheeki03/tirith/commit/bf14ac2404e6712ac24eb08419e7ec14a21f2b0f"
        },
        "date": 1786538072059,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 476,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 134,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 34626,
            "range": "± 314",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 248179,
            "range": "± 4377",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 213608,
            "range": "± 7873",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 199811,
            "range": "± 7539",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 24532,
            "range": "± 873",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 69,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 88,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "4c83aec02291af6b021409e7fd5cd4d188f8fd1c",
          "message": "Merge PR #162: DB-D publish v2 asset and signed index\n\nDB-D: publish the v2 asset and signed v2 index alongside v1 (Phase-4 cutover)",
          "timestamp": "2026-08-12T18:01:58+05:30",
          "tree_id": "85c4a63166f7e0e3bdb678f09f89248386eb22a9",
          "url": "https://github.com/sheeki03/tirith/commit/4c83aec02291af6b021409e7fd5cd4d188f8fd1c"
        },
        "date": 1786538103257,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 240,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 86,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 14641,
            "range": "± 195",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 144409,
            "range": "± 1785",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 123823,
            "range": "± 3856",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 114929,
            "range": "± 2044",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 18165,
            "range": "± 325",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 56,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 75,
            "range": "± 4",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "9c72dad8f91b0127f09b53456ddb9c17167eadb5",
          "message": "Merge PR #164: package firewall, runtime capsule, and MCP gateway hardening\n\nfeat: package firewall + runtime capsule + MCP gateway hardening (executive-verdict follow-on)",
          "timestamp": "2026-08-12T18:10:53+05:30",
          "tree_id": "b5e574eea5a17f9b48a0671d7b7f41c260cb78c2",
          "url": "https://github.com/sheeki03/tirith/commit/9c72dad8f91b0127f09b53456ddb9c17167eadb5"
        },
        "date": 1786538663774,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 348,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 102,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 30506,
            "range": "± 945",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 188863,
            "range": "± 2769",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 164841,
            "range": "± 7190",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 150637,
            "range": "± 686",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 20068,
            "range": "± 74",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 63,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 73,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "e5490709946380aab9bce128d80a103ba838bb55",
          "message": "Merge PR #169: bounded PDF preflight and fail-closed analysis\n\nfix(pdf): preflight nesting-depth guard for lopdf DoS (RUSTSEC-2026-0187)",
          "timestamp": "2026-08-12T18:28:38+05:30",
          "tree_id": "431e8e983a0e9cea7cceb6e8c5f8b8da67da4a17",
          "url": "https://github.com/sheeki03/tirith/commit/e5490709946380aab9bce128d80a103ba838bb55"
        },
        "date": 1786539718683,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 427,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 131,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 39760,
            "range": "± 197",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 248753,
            "range": "± 1084",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 214049,
            "range": "± 1017",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 197466,
            "range": "± 819",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 25983,
            "range": "± 76",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 69,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 91,
            "range": "± 2",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "e5dfec91f1fa1440d026b60681be3738dae11320",
          "message": "Merge PR #170: sanitize untrusted CLI output with exact approvals\n\nfeat(output): sanitize untrusted fields in human CLI output (terminal control + deceptive Unicode)",
          "timestamp": "2026-08-12T18:45:29+05:30",
          "tree_id": "b9eeb4e937e5c88074dfc965fc93ea1038f610bd",
          "url": "https://github.com/sheeki03/tirith/commit/e5dfec91f1fa1440d026b60681be3738dae11320"
        },
        "date": 1786540719443,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 552,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 132,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 34212,
            "range": "± 173",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 245542,
            "range": "± 2443",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 214493,
            "range": "± 1079",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 201371,
            "range": "± 862",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 25604,
            "range": "± 137",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 78,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 93,
            "range": "± 1",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "99c48b18f45d4fc0dd0573dea492d0f11c4bdeb4",
          "message": "Merge PR #171: structural GitHub Actions security checks\n\nfeat(cifile): structural GitHub Actions security checks",
          "timestamp": "2026-08-12T18:46:03+05:30",
          "tree_id": "720d5c9e885af953beeef494a1a7bc7f82d5e6d4",
          "url": "https://github.com/sheeki03/tirith/commit/99c48b18f45d4fc0dd0573dea492d0f11c4bdeb4"
        },
        "date": 1786540764850,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 482,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 133,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 34080,
            "range": "± 137",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 247242,
            "range": "± 2018",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 215333,
            "range": "± 1189",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 200116,
            "range": "± 827",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 25238,
            "range": "± 230",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 68,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 88,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "6809951c286b74268354a5250f1e2ca299d4dd0b",
          "message": "Merge PR #172: command and credential hardening\n\nfeat(command): reverse-shell and suspicious inline-interpreter detection, plus OpenAI/HF/PyPI/PGP credentials",
          "timestamp": "2026-08-12T18:55:09+05:30",
          "tree_id": "dd140cbf284faaabe2b769a25ddb6d49399fef61",
          "url": "https://github.com/sheeki03/tirith/commit/6809951c286b74268354a5250f1e2ca299d4dd0b"
        },
        "date": 1786541310566,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 480,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 139,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 33583,
            "range": "± 930",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 247294,
            "range": "± 1590",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 213095,
            "range": "± 2611",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 198308,
            "range": "± 2724",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 25052,
            "range": "± 90",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 69,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 88,
            "range": "± 5",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "24a20824f3e0c5b4db3c0393a32409000b7d84b9",
          "message": "feat(threatdb): DigitalSide gated feed source (#173)\n\nfeat(threatdb): DigitalSide gated feed source (defined, CI-disabled pending freshness)",
          "timestamp": "2026-08-12T19:01:13+05:30",
          "tree_id": "277e58e5720b7f70ef5e27a697fead70f3394c0f",
          "url": "https://github.com/sheeki03/tirith/commit/24a20824f3e0c5b4db3c0393a32409000b7d84b9"
        },
        "date": 1786541676052,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 268,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 90,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 16710,
            "range": "± 359",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 166194,
            "range": "± 2365",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 143793,
            "range": "± 2241",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 134877,
            "range": "± 2437",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 21073,
            "range": "± 428",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 64,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 79,
            "range": "± 2",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "7db3bed6c5d38b4433e37495da1b0af8010aae33",
          "message": "docs(research): offline-rustsec, web3-phishing, and native-yara spike decisions (#174)\n\ndocs(research): offline-rustsec, web3-phishing, and native-yara spike decision docs",
          "timestamp": "2026-08-12T19:03:53+05:30",
          "tree_id": "2b13a72691218e3ecbd07ae64b06925b0fe99abb",
          "url": "https://github.com/sheeki03/tirith/commit/7db3bed6c5d38b4433e37495da1b0af8010aae33"
        },
        "date": 1786541835219,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 478,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 137,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 34806,
            "range": "± 191",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 248040,
            "range": "± 2395",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 214226,
            "range": "± 2893",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 199369,
            "range": "± 1145",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 24769,
            "range": "± 122",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 68,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 87,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "13f366f03462f81beead84671a8c7b70b3ec98cf",
          "message": "revert: keep PR #174 research artifacts internal (#192)\n\nrevert: keep PR #174 research artifacts internal",
          "timestamp": "2026-08-12T19:21:54+05:30",
          "tree_id": "277e58e5720b7f70ef5e27a697fead70f3394c0f",
          "url": "https://github.com/sheeki03/tirith/commit/13f366f03462f81beead84671a8c7b70b3ec98cf"
        },
        "date": 1786542896518,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 238,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 80,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 14520,
            "range": "± 454",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 147553,
            "range": "± 7547",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 127143,
            "range": "± 6730",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 115084,
            "range": "± 6667",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 18309,
            "range": "± 1188",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 58,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 70,
            "range": "± 3",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "d5c9bbc27c76a665e99a65c2271be7c91eb8c8dd",
          "message": "fix(security): DeepSec R1 1/5: supervised execution, transactional installs, and signing (#183)\n\nfix(security): DeepSec R1 1/5: supervised execution, transactional installs, and signing",
          "timestamp": "2026-08-12T20:05:38+05:30",
          "tree_id": "c210496b4ff686d9c8cd2801fc2fe40198b7fb02",
          "url": "https://github.com/sheeki03/tirith/commit/d5c9bbc27c76a665e99a65c2271be7c91eb8c8dd"
        },
        "date": 1786545527175,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 445,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 132,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 40895,
            "range": "± 808",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 248929,
            "range": "± 1982",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 219774,
            "range": "± 1292",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 198496,
            "range": "± 1633",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 25738,
            "range": "± 72",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 79,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 93,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "438ea3afc2f36ff5725639ea8802e6aee452db9e",
          "message": "Merge pull request #184 from sheeki03/codex/deepsec-r1b-network-threatdb\n\nfix(security): DeepSec R1 2/5: network, threatdb, resolver, and output boundaries",
          "timestamp": "2026-08-12T21:23:19+05:30",
          "tree_id": "107f8490d4325ecdfc3409c172b787cbacc59b2f",
          "url": "https://github.com/sheeki03/tirith/commit/438ea3afc2f36ff5725639ea8802e6aee452db9e"
        },
        "date": 1786550189821,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 434,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 131,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 40322,
            "range": "± 371",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 242514,
            "range": "± 3642",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 221359,
            "range": "± 3294",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 194749,
            "range": "± 5908",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 25927,
            "range": "± 268",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 79,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 92,
            "range": "± 1",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "168dabbcd4f2b08d75a696e06309a094ae99b782",
          "message": "Merge pull request #185 from sheeki03/codex/deepsec-r1c-setup-provenance\n\nfix(security): DeepSec R1 3/5: setup transactions, install provenance, and script execution",
          "timestamp": "2026-08-12T22:23:31+05:30",
          "tree_id": "6659b8260088ffc420355fe6652be166abfe51ac",
          "url": "https://github.com/sheeki03/tirith/commit/168dabbcd4f2b08d75a696e06309a094ae99b782"
        },
        "date": 1786553910858,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 300,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 105,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 18703,
            "range": "± 340",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 177659,
            "range": "± 2972",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 153315,
            "range": "± 674",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 142910,
            "range": "± 793",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 23503,
            "range": "± 44",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 70,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 81,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "35979aaa72fdf19b5421c7e784d8cff4c2ea57e4",
          "message": "Merge pull request #186 from sheeki03/codex/deepsec-r1d-exec-state-core\n\nfix(security): DeepSec R1 4/5: execution state, supervision, and policy core",
          "timestamp": "2026-08-12T23:03:45+05:30",
          "tree_id": "c2ed46b9ea6937f55e1774bc4965cde000814b5c",
          "url": "https://github.com/sheeki03/tirith/commit/35979aaa72fdf19b5421c7e784d8cff4c2ea57e4"
        },
        "date": 1786556251615,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 520,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 127,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 83629,
            "range": "± 1658",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 457864,
            "range": "± 7788",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 593786,
            "range": "± 13572",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 313240,
            "range": "± 2215",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 24638,
            "range": "± 334",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 78,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 91,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "7a58c55b51e41eb1f5ef50cde75b10cfadd6f24e",
          "message": "Merge pull request #179 from sheeki03/codex/deepsec-r1-critical-boundaries\n\nfix(security): DeepSec R1 5/5: close parser rules, hooks, threatdb, and release boundaries",
          "timestamp": "2026-08-12T23:35:37+05:30",
          "tree_id": "d76069d388f2f5785bc19c42d4336bfaf016e115",
          "url": "https://github.com/sheeki03/tirith/commit/7a58c55b51e41eb1f5ef50cde75b10cfadd6f24e"
        },
        "date": 1786558150054,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 502,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 127,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 82645,
            "range": "± 740",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 446298,
            "range": "± 2807",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 580009,
            "range": "± 4142",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 310806,
            "range": "± 3164",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 24990,
            "range": "± 367",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 78,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 92,
            "range": "± 2",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "779e7d969b1a2c512b78791a2f3783355a94304b",
          "message": "Merge pull request #187 from sheeki03/codex/deepsec-r2a-core-hardening\n\nfix(security): DeepSec R2 1/2: core hardening queue",
          "timestamp": "2026-08-13T00:36:49+05:30",
          "tree_id": "4ac95a1378666f1d975c82472205791ea8811c7a",
          "url": "https://github.com/sheeki03/tirith/commit/779e7d969b1a2c512b78791a2f3783355a94304b"
        },
        "date": 1786561831289,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 462,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 125,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 93351,
            "range": "± 539",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 426179,
            "range": "± 4334",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 558246,
            "range": "± 10973",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 288855,
            "range": "± 1501",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 32596,
            "range": "± 89",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 80,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 92,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "7264d760ddd3e2dfccc5d3a941082cef897491a8",
          "message": "fix(security): DeepSec R2 2/2: CLI, license server, and CI hardening (#180)\n\nfix(security): DeepSec R2 2/2: CLI, license server, and CI hardening",
          "timestamp": "2026-08-13T14:23:20+05:30",
          "tree_id": "3790ec39e8ed43e1e41002a0820af09220f727d1",
          "url": "https://github.com/sheeki03/tirith/commit/7264d760ddd3e2dfccc5d3a941082cef897491a8"
        },
        "date": 1786611432183,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 494,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 123,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 82206,
            "range": "± 415",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 448819,
            "range": "± 9193",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 578349,
            "range": "± 13294",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 305337,
            "range": "± 2748",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 31482,
            "range": "± 369",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 78,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 93,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "3e7c62d46a724f8a05e0b8cddea7005babd677e5",
          "message": "fix(security): remediate DeepSec R3 reliability and convergence queue (#181)",
          "timestamp": "2026-08-13T16:18:16+05:30",
          "tree_id": "26f51f7a4e42866fbb959860149c2ca1d567458c",
          "url": "https://github.com/sheeki03/tirith/commit/3e7c62d46a724f8a05e0b8cddea7005babd677e5"
        },
        "date": 1786618315635,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 457,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 125,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 91942,
            "range": "± 1725",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 427020,
            "range": "± 5009",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 547912,
            "range": "± 3637",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 291052,
            "range": "± 3346",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 31531,
            "range": "± 124",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 80,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 93,
            "range": "± 0",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "6a7ba1d552ded7589791b5276f22868405499ced",
          "message": "merge: consolidate community fixes and agent integrations\n\nLand the verified release stack on main.",
          "timestamp": "2026-08-24T00:58:33+05:30",
          "tree_id": "9f982495493625db627fbb21e504df215d1c789e",
          "url": "https://github.com/sheeki03/tirith/commit/6a7ba1d552ded7589791b5276f22868405499ced"
        },
        "date": 1787513841168,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 453,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 128,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 108723,
            "range": "± 629",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 625193,
            "range": "± 6782",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 879182,
            "range": "± 5356",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 431470,
            "range": "± 7439",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 33551,
            "range": "± 517",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 83,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 101,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 107533,
            "range": "± 241",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 18995,
            "range": "± 638",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 31303,
            "range": "± 122",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 56024,
            "range": "± 239",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 17609,
            "range": "± 82",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 711287,
            "range": "± 5905",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6326,
            "range": "± 25",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1895,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3415,
            "range": "± 26",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 20905,
            "range": "± 299",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 996272,
            "range": "± 12054",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 123724,
            "range": "± 2281",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 640738,
            "range": "± 7716",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1317,
            "range": "± 3",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "48748dc9e13a23c618e7cd31f848a199831aee70",
          "message": "Merge pull request #214 from sheeki03/codex/fix-threatdb-update-213\n\nfix(threatdb): restore fresh-client updates and unblock builds",
          "timestamp": "2026-08-24T16:39:53+05:30",
          "tree_id": "ed9ddd08f26eb767e9e6820bf1a2d4117cc18baf",
          "url": "https://github.com/sheeki03/tirith/commit/48748dc9e13a23c618e7cd31f848a199831aee70"
        },
        "date": 1787570217593,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 450,
            "range": "± 34",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 132,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 108384,
            "range": "± 1662",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 625228,
            "range": "± 3668",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 885531,
            "range": "± 4444",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 435013,
            "range": "± 6361",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 33310,
            "range": "± 751",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 82,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 101,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 108457,
            "range": "± 985",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 19004,
            "range": "± 63",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 31810,
            "range": "± 818",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 56803,
            "range": "± 122",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 17960,
            "range": "± 336",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 720009,
            "range": "± 3152",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6400,
            "range": "± 43",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1919,
            "range": "± 24",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3587,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21112,
            "range": "± 81",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 998042,
            "range": "± 31642",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 123054,
            "range": "± 972",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 638366,
            "range": "± 9413",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1271,
            "range": "± 4",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "f8ec865e11704a3452db8d85fadfdf3588cfa736",
          "message": "Merge pull request #215 from sheeki03/codex/fix-threatdb-ossf-snapshot-cap\n\nfix(threatdb): calibrate pinned OpenSSF snapshot bounds",
          "timestamp": "2026-08-24T17:23:39+05:30",
          "tree_id": "9a71c7c5365670a4720d68452331ecd714eddd4a",
          "url": "https://github.com/sheeki03/tirith/commit/f8ec865e11704a3452db8d85fadfdf3588cfa736"
        },
        "date": 1787572846928,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 458,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 128,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 107884,
            "range": "± 5274",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 628477,
            "range": "± 10670",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 877087,
            "range": "± 3959",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 429192,
            "range": "± 13127",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 32752,
            "range": "± 793",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 83,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 101,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 107892,
            "range": "± 403",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 18928,
            "range": "± 324",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 32339,
            "range": "± 844",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 56804,
            "range": "± 450",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 18388,
            "range": "± 88",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 724509,
            "range": "± 12314",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6426,
            "range": "± 38",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1945,
            "range": "± 66",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3513,
            "range": "± 27",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21437,
            "range": "± 553",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 1016791,
            "range": "± 24725",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 124448,
            "range": "± 879",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 643372,
            "range": "± 16479",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1285,
            "range": "± 3",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "ed187b8c230edb2dff3df81f09f214a9ba40c291",
          "message": "Merge pull request #216 from sheeki03/codex/fix-threatdb-ossf-parser\n\nfix(threatdb): parse the pinned OpenSSF corpus and restore publication",
          "timestamp": "2026-08-25T05:12:13+05:30",
          "tree_id": "d43b431a39bacfaefbf62a026645e74e1838b5c1",
          "url": "https://github.com/sheeki03/tirith/commit/ed187b8c230edb2dff3df81f09f214a9ba40c291"
        },
        "date": 1787615354572,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 452,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 128,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 108651,
            "range": "± 644",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 627861,
            "range": "± 3239",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 883714,
            "range": "± 3875",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 435658,
            "range": "± 1858",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 33477,
            "range": "± 152",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 82,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 101,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 107905,
            "range": "± 933",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 18983,
            "range": "± 94",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 31790,
            "range": "± 357",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 56843,
            "range": "± 945",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 18141,
            "range": "± 38",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 727135,
            "range": "± 2830",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6378,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1909,
            "range": "± 44",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3380,
            "range": "± 31",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21062,
            "range": "± 68",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 998196,
            "range": "± 12517",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 122647,
            "range": "± 641",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 642441,
            "range": "± 2562",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1257,
            "range": "± 11",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "sheeki003",
            "username": "sheeki03"
          },
          "committer": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "sheeki003",
            "username": "sheeki03"
          },
          "distinct": true,
          "id": "a5a1e8a62a427458738c8a3c25ca9fb949a8ac6b",
          "message": "Merge pull request #218 from sheeki03/codex/threatdb-open-tail-materialization\n\nfix(threatdb): materialize open-ended OpenSSF ranges from the registry",
          "timestamp": "2026-08-25T08:23:07+05:30",
          "tree_id": "43af407bf85dc8b50dd900b6dfb734b464ebb18d",
          "url": "https://github.com/sheeki03/tirith/commit/a5a1e8a62a427458738c8a3c25ca9fb949a8ac6b"
        },
        "date": 1787626826886,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 501,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 125,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 99239,
            "range": "± 2027",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 655063,
            "range": "± 3063",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 915908,
            "range": "± 7276",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 469026,
            "range": "± 7046",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 33017,
            "range": "± 189",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 93,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 105,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 98975,
            "range": "± 634",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 20259,
            "range": "± 111",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 33518,
            "range": "± 158",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 52383,
            "range": "± 282",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 19398,
            "range": "± 619",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 684350,
            "range": "± 12574",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6635,
            "range": "± 33",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1669,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3069,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21014,
            "range": "± 172",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 1008840,
            "range": "± 25173",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 135389,
            "range": "± 1374",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 637996,
            "range": "± 10828",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1058,
            "range": "± 5",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "37dfb0f4372496f5c7336d7dad9c165dd92524a1",
          "message": "Merge pull request #219 from sheeki03/codex/release-0.4.0\n\nchore(release): prepare Tirith v0.4.0",
          "timestamp": "2026-08-26T00:08:36+05:30",
          "tree_id": "cf74d56df98e120eb4192eb0d949a8bfe41c446d",
          "url": "https://github.com/sheeki03/tirith/commit/37dfb0f4372496f5c7336d7dad9c165dd92524a1"
        },
        "date": 1787683539365,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 490,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 123,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 98881,
            "range": "± 693",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 649883,
            "range": "± 16216",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 902122,
            "range": "± 7790",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 463837,
            "range": "± 2887",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 32508,
            "range": "± 207",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 93,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 105,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 99315,
            "range": "± 2694",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 19820,
            "range": "± 156",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 32344,
            "range": "± 139",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 51588,
            "range": "± 352",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 18545,
            "range": "± 538",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 677133,
            "range": "± 36041",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6504,
            "range": "± 71",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1689,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3184,
            "range": "± 53",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21085,
            "range": "± 263",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 1001549,
            "range": "± 56408",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 133670,
            "range": "± 2000",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 625107,
            "range": "± 8055",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1047,
            "range": "± 20",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "e35a7614f284a43f6077cafc830ec826a2733ab3",
          "message": "Merge pull request #220 from sheeki03/codex/recover-threatdb-rolling-release\n\nfix: migrate rolling ThreatDB release channel",
          "timestamp": "2026-08-26T02:03:33+05:30",
          "tree_id": "32d53b6b50a690b94bfe173b0403bccb384385ea",
          "url": "https://github.com/sheeki03/tirith/commit/e35a7614f284a43f6077cafc830ec826a2733ab3"
        },
        "date": 1787690455379,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 511,
            "range": "± 21",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 124,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 100037,
            "range": "± 3082",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 650801,
            "range": "± 18399",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 908281,
            "range": "± 12970",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 463344,
            "range": "± 4935",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 32802,
            "range": "± 688",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 93,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 105,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 101193,
            "range": "± 5739",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 20095,
            "range": "± 361",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 33286,
            "range": "± 431",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 52093,
            "range": "± 1506",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 18822,
            "range": "± 145",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 690862,
            "range": "± 10507",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6645,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1667,
            "range": "± 19",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3232,
            "range": "± 68",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21280,
            "range": "± 243",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 1009051,
            "range": "± 12610",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 134976,
            "range": "± 674",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 631529,
            "range": "± 10755",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1066,
            "range": "± 31",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c059ffc5e5182c5f1a5bfeb5414822833b898dc8",
          "message": "Merge pull request #225 from sheeki03/fix/receipt-exe-symlink",
          "timestamp": "2026-09-02T08:17:16+05:30",
          "tree_id": "bcf2bca9b9c8255d2d21193dc151461c205ecef9",
          "url": "https://github.com/sheeki03/tirith/commit/c059ffc5e5182c5f1a5bfeb5414822833b898dc8"
        },
        "date": 1788317658826,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 442,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 128,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 108812,
            "range": "± 966",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 633553,
            "range": "± 3776",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 886489,
            "range": "± 4845",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 437234,
            "range": "± 2671",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 34264,
            "range": "± 121",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 104,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 118,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 108407,
            "range": "± 339",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 19069,
            "range": "± 41",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 32381,
            "range": "± 249",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 56844,
            "range": "± 207",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 18247,
            "range": "± 49",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 724499,
            "range": "± 7093",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6403,
            "range": "± 23",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1916,
            "range": "± 19",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3243,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21394,
            "range": "± 76",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 1038361,
            "range": "± 20544",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 127517,
            "range": "± 2468",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 651068,
            "range": "± 4946",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1280,
            "range": "± 4",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "10fe098dff662c0630cb861988f05f677b69b6a4",
          "message": "Merge pull request #227 from sheeki03/fix/triage-quick-wins",
          "timestamp": "2026-09-02T08:18:18+05:30",
          "tree_id": "5b1565f797263193ec9e8cbcc83c0b90b2d78eee",
          "url": "https://github.com/sheeki03/tirith/commit/10fe098dff662c0630cb861988f05f677b69b6a4"
        },
        "date": 1788317722773,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 517,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 124,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 99008,
            "range": "± 5769",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 645196,
            "range": "± 14589",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 909299,
            "range": "± 3621",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 469155,
            "range": "± 6563",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 33015,
            "range": "± 171",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 93,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 104,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 98671,
            "range": "± 815",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 20688,
            "range": "± 278",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 34103,
            "range": "± 167",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 53151,
            "range": "± 443",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 19764,
            "range": "± 774",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 683308,
            "range": "± 8801",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6487,
            "range": "± 32",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1656,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3102,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21348,
            "range": "± 82",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 1074397,
            "range": "± 37700",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 137217,
            "range": "± 1473",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 631382,
            "range": "± 2752",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1052,
            "range": "± 3",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "ba1f6155c007ed6928f61b0d6ecf5f7d9b068e0c",
          "message": "Merge pull request #228 from sheeki03/feat/bash-enter-macro-dispatch",
          "timestamp": "2026-09-02T08:18:38+05:30",
          "tree_id": "a9bc91e9b3237d5bb8d3e54801d4c7b107107edf",
          "url": "https://github.com/sheeki03/tirith/commit/ba1f6155c007ed6928f61b0d6ecf5f7d9b068e0c"
        },
        "date": 1788317723471,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 353,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 99,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 83711,
            "range": "± 604",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 479681,
            "range": "± 6023",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 675814,
            "range": "± 8924",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 330275,
            "range": "± 6721",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 25747,
            "range": "± 205",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 64,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 82,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 83679,
            "range": "± 196",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 15094,
            "range": "± 224",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 25798,
            "range": "± 119",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 44588,
            "range": "± 124",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 14578,
            "range": "± 215",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 554558,
            "range": "± 2484",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 4836,
            "range": "± 17",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1356,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2520,
            "range": "± 55",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 16539,
            "range": "± 43",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 775912,
            "range": "± 7640",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 98674,
            "range": "± 293",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 501885,
            "range": "± 12367",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1035,
            "range": "± 11",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "2df4c1eeb5e6c141fab548672943734c2595af8d",
          "message": "Merge pull request #229 from sheeki03/codex/threatdb-source-refresh",
          "timestamp": "2026-09-02T08:18:53+05:30",
          "tree_id": "eeae7560da20ead2093623863d52da6c926b8927",
          "url": "https://github.com/sheeki03/tirith/commit/2df4c1eeb5e6c141fab548672943734c2595af8d"
        },
        "date": 1788317764850,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 458,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 128,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 107496,
            "range": "± 213",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 618250,
            "range": "± 2558",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 879042,
            "range": "± 9566",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 430269,
            "range": "± 2936",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 33685,
            "range": "± 363",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 82,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 106,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 107538,
            "range": "± 264",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 19432,
            "range": "± 77",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 32525,
            "range": "± 258",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 57414,
            "range": "± 143",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 18691,
            "range": "± 86",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 718286,
            "range": "± 2751",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6368,
            "range": "± 24",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1723,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3214,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21329,
            "range": "± 82",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 1008272,
            "range": "± 16638",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 127347,
            "range": "± 1010",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 643582,
            "range": "± 2414",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1240,
            "range": "± 3",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "315cf1eb72291b726e9645db84a435a7a9f98b3d",
          "message": "Merge pull request #230 from sheeki03/codex/threatdb-pin-automation",
          "timestamp": "2026-09-02T08:19:08+05:30",
          "tree_id": "2d46bd7fce5c979f7511d4b9f457fbb23f89d60e",
          "url": "https://github.com/sheeki03/tirith/commit/315cf1eb72291b726e9645db84a435a7a9f98b3d"
        },
        "date": 1788317766790,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 440,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 127,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 107604,
            "range": "± 530",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 615781,
            "range": "± 3522",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 874265,
            "range": "± 3536",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 431737,
            "range": "± 2215",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 33366,
            "range": "± 84",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 83,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 106,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 107447,
            "range": "± 792",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 19439,
            "range": "± 94",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 32794,
            "range": "± 162",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 57217,
            "range": "± 134",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 18799,
            "range": "± 50",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 730401,
            "range": "± 14123",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6251,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1710,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3352,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 20969,
            "range": "± 86",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 1000041,
            "range": "± 7421",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 125748,
            "range": "± 1607",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 640764,
            "range": "± 1665",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1259,
            "range": "± 1",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "5387b03de2ac5d530930a7cb3030411e04cf4302",
          "message": "Merge pull request #231 from sheeki03/codex/hermes-managed-self-update",
          "timestamp": "2026-09-02T08:19:22+05:30",
          "tree_id": "48b55b93bbc5264b89d248b3edb736b4eed57d1e",
          "url": "https://github.com/sheeki03/tirith/commit/5387b03de2ac5d530930a7cb3030411e04cf4302"
        },
        "date": 1788317788195,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 452,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 132,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 106893,
            "range": "± 236",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 630579,
            "range": "± 16007",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 879468,
            "range": "± 4171",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 428971,
            "range": "± 3147",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 32507,
            "range": "± 179",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 82,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 105,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 107735,
            "range": "± 767",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 19494,
            "range": "± 72",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 32480,
            "range": "± 104",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 57021,
            "range": "± 647",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 18732,
            "range": "± 39",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 726854,
            "range": "± 2924",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6296,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1721,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3315,
            "range": "± 23",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21145,
            "range": "± 165",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 1005390,
            "range": "± 6816",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 128033,
            "range": "± 446",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 649869,
            "range": "± 2658",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1243,
            "range": "± 4",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "6e5bc6816878eeb3ab8b1b463966b737985b670e",
          "message": "Merge pull request #233 from sheeki03/release/v0.4.1",
          "timestamp": "2026-09-02T10:03:50+05:30",
          "tree_id": "0185b43c441214b809add2d469e320d7431a6cf9",
          "url": "https://github.com/sheeki03/tirith/commit/6e5bc6816878eeb3ab8b1b463966b737985b670e"
        },
        "date": 1788324056090,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 491,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 121,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 98314,
            "range": "± 1955",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 651224,
            "range": "± 19922",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 899464,
            "range": "± 3630",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 462015,
            "range": "± 4150",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 34114,
            "range": "± 131",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 93,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 105,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 98643,
            "range": "± 1149",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 20341,
            "range": "± 115",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 33977,
            "range": "± 120",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 52594,
            "range": "± 326",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 19253,
            "range": "± 151",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 687052,
            "range": "± 9055",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6464,
            "range": "± 151",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1673,
            "range": "± 34",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3233,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21332,
            "range": "± 123",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 1101869,
            "range": "± 24371",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 138177,
            "range": "± 869",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 643782,
            "range": "± 6416",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1074,
            "range": "± 5",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "8b5fce331191732608597c0bc48d5e86381af37b",
          "message": "Fix ThreatDB publishing failures and 0.4.1 shell regressions (#243)\n\n* fix: restore ThreatDB automation and shell compatibility\n\n* style: format optional ThreatDB index handling\n\n* test: harden timeout and home-path regressions\n\n* test: distinguish literal home commands from dynamic leaders",
          "timestamp": "2026-09-11T16:50:37+05:30",
          "tree_id": "a69dee816258662a9002b9cccfcb120f0a2f9a10",
          "url": "https://github.com/sheeki03/tirith/commit/8b5fce331191732608597c0bc48d5e86381af37b"
        },
        "date": 1789126155522,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 465,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 127,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 107870,
            "range": "± 925",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 630752,
            "range": "± 14308",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 867436,
            "range": "± 6369",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 438053,
            "range": "± 13380",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 33926,
            "range": "± 62",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 81,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 98,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 108778,
            "range": "± 2560",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 19192,
            "range": "± 63",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 31608,
            "range": "± 81",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 57319,
            "range": "± 2154",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 18054,
            "range": "± 107",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 741679,
            "range": "± 8936",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6438,
            "range": "± 29",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1893,
            "range": "± 29",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3329,
            "range": "± 50",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21345,
            "range": "± 391",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 1015346,
            "range": "± 15782",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 123665,
            "range": "± 658",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 648134,
            "range": "± 6597",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1262,
            "range": "± 2",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "db50713b8f0fc082111c62ffe399d6313516a932",
          "message": "fix: compare ThreatDB source timestamps by instant (#244)",
          "timestamp": "2026-09-11T17:13:10+05:30",
          "tree_id": "a51c683cf207c2882c886ca29274e31277d86637",
          "url": "https://github.com/sheeki03/tirith/commit/db50713b8f0fc082111c62ffe399d6313516a932"
        },
        "date": 1789127348199,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 211,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 61,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 68538,
            "range": "± 460",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 342845,
            "range": "± 2545",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 462125,
            "range": "± 14416",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 238902,
            "range": "± 511",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 18325,
            "range": "± 80",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 42,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 51,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 68477,
            "range": "± 1000",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 10388,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 17976,
            "range": "± 38",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 35722,
            "range": "± 59",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 10113,
            "range": "± 111",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 452031,
            "range": "± 699",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 3845,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 985,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 1781,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 11699,
            "range": "± 108",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 502596,
            "range": "± 7491",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 69279,
            "range": "± 1531",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 356257,
            "range": "± 495",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 783,
            "range": "± 2",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "9f2c652a8378ac78913fadfca7a4960397b33047",
          "message": "Fix shell receipt activation, database reloads, and costly runtime paths (#246)\n\n* Avoid repeated rule compilation and stale ThreatDB cache state\n\n* Bound diagnostic log reads and retain the resolved daemon policy\n\n* Restore native shell receipts through npm and reduce prompt overhead\n\n* Allow entitled trial subscriptions to refresh license tokens\n\n* Document unreleased reliability and performance fixes\n\n* Reuse the projected event window when expiring correlation markers\n\n* Verify the existing endpoint redaction contract in the batch regression\n\n* Preserve shell executable resolution on non-Unix platforms\n\n* Cancel superseded pull request fuzz and packaging checks",
          "timestamp": "2026-09-11T19:51:36+05:30",
          "tree_id": "a8ff50ba3bf364f18a4f24dcc5298961964fffe9",
          "url": "https://github.com/sheeki03/tirith/commit/9f2c652a8378ac78913fadfca7a4960397b33047"
        },
        "date": 1789136917425,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 490,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 123,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 98398,
            "range": "± 904",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 654424,
            "range": "± 6171",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 901845,
            "range": "± 3653",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 469040,
            "range": "± 2723",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 33181,
            "range": "± 436",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 92,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 105,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 98008,
            "range": "± 1421",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 19750,
            "range": "± 134",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 33546,
            "range": "± 156",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 51936,
            "range": "± 3618",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 19282,
            "range": "± 168",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 688622,
            "range": "± 3627",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6550,
            "range": "± 36",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1699,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3043,
            "range": "± 70",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21288,
            "range": "± 346",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 1023242,
            "range": "± 35027",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 134391,
            "range": "± 798",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 641934,
            "range": "± 1916",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 993,
            "range": "± 4",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "46bc68193dc307474fff103a277007e06a2a778c",
          "message": "Merge pull request #247 from sheeki03/codex/release-0.4.2\n\nRelease 0.4.2",
          "timestamp": "2026-09-11T20:59:30+05:30",
          "tree_id": "6f957f67b0e05c21bffb08bf20655d136641c2f6",
          "url": "https://github.com/sheeki03/tirith/commit/46bc68193dc307474fff103a277007e06a2a778c"
        },
        "date": 1789140993037,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 484,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 124,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 97654,
            "range": "± 1026",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 649144,
            "range": "± 8859",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 903660,
            "range": "± 3577",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 461764,
            "range": "± 2575",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 34276,
            "range": "± 517",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 93,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 105,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 97225,
            "range": "± 364",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 19739,
            "range": "± 30",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 33220,
            "range": "± 101",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 51562,
            "range": "± 167",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 18683,
            "range": "± 198",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 680160,
            "range": "± 3664",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6525,
            "range": "± 48",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1667,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3263,
            "range": "± 146",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 20629,
            "range": "± 114",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 1024915,
            "range": "± 18844",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 130931,
            "range": "± 528",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 649448,
            "range": "± 4645",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1012,
            "range": "± 9",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "41898282+github-actions[bot]@users.noreply.github.com",
            "name": "github-actions[bot]",
            "username": "github-actions[bot]"
          },
          "committer": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "sheeki003",
            "username": "sheeki03"
          },
          "distinct": true,
          "id": "0e3bd83727e5c062786897b46d88933cde7a11e7",
          "message": "chore: update threatdb manifest to v1789141000705",
          "timestamp": "2026-09-11T21:08:56+05:30",
          "tree_id": "6248206c661c3a62ec7dca338e129390fedad53c",
          "url": "https://github.com/sheeki03/tirith/commit/0e3bd83727e5c062786897b46d88933cde7a11e7"
        },
        "date": 1789141558820,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 369,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 99,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 83000,
            "range": "± 340",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 477222,
            "range": "± 3543",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 672887,
            "range": "± 7267",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 333728,
            "range": "± 2326",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 26500,
            "range": "± 101",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 64,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 83,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 82935,
            "range": "± 5505",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 14454,
            "range": "± 333",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 24722,
            "range": "± 83",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 43856,
            "range": "± 137",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 14053,
            "range": "± 87",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 554046,
            "range": "± 4383",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 4899,
            "range": "± 186",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1476,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2528,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 16215,
            "range": "± 165",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 772537,
            "range": "± 1873",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 94199,
            "range": "± 273",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 510881,
            "range": "± 1248",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 964,
            "range": "± 15",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "7fd35101568bb06ee0d361dc1d4a4d193c5f60fd",
          "message": "docs: pin the GitHub Action example to version 0.4.2\n\nUse the existing v0.4.2 action tag and explicitly select CLI version 0.4.2 so the documented example resolves to a valid release.",
          "timestamp": "2026-09-11T21:42:27+05:30",
          "tree_id": "045ee02fdf24603391d40db9ede21d33c6226744",
          "url": "https://github.com/sheeki03/tirith/commit/7fd35101568bb06ee0d361dc1d4a4d193c5f60fd"
        },
        "date": 1789143584397,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 495,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 126,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 99859,
            "range": "± 9962",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 666944,
            "range": "± 2877",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 916648,
            "range": "± 3298",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 468648,
            "range": "± 1846",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 33525,
            "range": "± 105",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 93,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 106,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 101091,
            "range": "± 325",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 19808,
            "range": "± 149",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 33372,
            "range": "± 2631",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 52452,
            "range": "± 263",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 18806,
            "range": "± 181",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 687842,
            "range": "± 3256",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6586,
            "range": "± 35",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1702,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 3393,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21389,
            "range": "± 58",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 1039529,
            "range": "± 12219",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 132553,
            "range": "± 2502",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 645725,
            "range": "± 2867",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1011,
            "range": "± 1",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "474eb36e848db48df42dd3522900ebf1dfb938b3",
          "message": "Merge pull request #250 from sheeki03/codex/next-cycle-foundations\n\nIntegrate the reviewed Tirith 0.5.0 release stack",
          "timestamp": "2026-11-03T02:54:27+05:30",
          "tree_id": "b80b4d8bf58fa41bcdb1892f904e688f5c4b71ae",
          "url": "https://github.com/sheeki03/tirith/commit/474eb36e848db48df42dd3522900ebf1dfb938b3"
        },
        "date": 1793655356083,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 513,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 124,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 181691,
            "range": "± 3572",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 712914,
            "range": "± 4136",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 1061903,
            "range": "± 22520",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 540297,
            "range": "± 26733",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 34698,
            "range": "± 209",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 95,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 88,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 181245,
            "range": "± 5024",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 20697,
            "range": "± 214",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 35910,
            "range": "± 256",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 45579,
            "range": "± 631",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 19889,
            "range": "± 71",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 660263,
            "range": "± 15967",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 7090,
            "range": "± 23",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1730,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2649,
            "range": "± 18",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21833,
            "range": "± 254",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 884944,
            "range": "± 8561",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 159959,
            "range": "± 804",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 788918,
            "range": "± 8971",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1089,
            "range": "± 8",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "832191727db636eb9d49fe30c1fd8468f190e420",
          "message": "Merge pull request #287 from sheeki03/fix/threatdb-publication-cache-window\n\nfix(ci): cover the Threat DB discovery cache lifetime",
          "timestamp": "2026-11-03T06:10:46+05:30",
          "tree_id": "00331c3be1a6bcb6e1c6cd7bb1d656052f918e13",
          "url": "https://github.com/sheeki03/tirith/commit/832191727db636eb9d49fe30c1fd8468f190e420"
        },
        "date": 1793667009244,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 502,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 122,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 182743,
            "range": "± 966",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 720721,
            "range": "± 2678",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 1067156,
            "range": "± 10935",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 548379,
            "range": "± 3007",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 35049,
            "range": "± 161",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 95,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 88,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 182045,
            "range": "± 711",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 20941,
            "range": "± 399",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 36257,
            "range": "± 2809",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 45995,
            "range": "± 788",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 20066,
            "range": "± 184",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 667905,
            "range": "± 11456",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 7206,
            "range": "± 132",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1678,
            "range": "± 65",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2649,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21847,
            "range": "± 84",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 889630,
            "range": "± 7348",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 161985,
            "range": "± 5409",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 774667,
            "range": "± 5865",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1083,
            "range": "± 6",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b25e118b05f4de6c10dc6094dc08f7d40b3c8c18",
          "message": "Merge pull request #290 from sheeki03/docs/v0.5.0-accuracy\n\ndocs: bring the threat model and published docs up to 0.5.0",
          "timestamp": "2026-11-11T22:23:30+05:30",
          "tree_id": "d989acc4e886de3568892671fa48095181d35b88",
          "url": "https://github.com/sheeki03/tirith/commit/b25e118b05f4de6c10dc6094dc08f7d40b3c8c18"
        },
        "date": 1794416712009,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 321,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 104,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 103494,
            "range": "± 552",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 597387,
            "range": "± 6030",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 931351,
            "range": "± 8237",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 427940,
            "range": "± 10294",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 29541,
            "range": "± 557",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 81,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 77,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 103537,
            "range": "± 688",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 20135,
            "range": "± 199",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 34464,
            "range": "± 400",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 32356,
            "range": "± 149",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 19397,
            "range": "± 128",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 488709,
            "range": "± 4162",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 7019,
            "range": "± 24",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1424,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2219,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 19571,
            "range": "± 97",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 815955,
            "range": "± 5129",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 150000,
            "range": "± 1078",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 652930,
            "range": "± 4667",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1061,
            "range": "± 4",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b6cfc0759b3205c3196ee0f26772f75e9213e640",
          "message": "Merge pull request #291 from sheeki03/fix/offline-and-parallel\n\nfix: offline mode network boundary, GNU parallel analysis, arg-file exfiltration",
          "timestamp": "2026-11-12T01:30:02+05:30",
          "tree_id": "82edb8c31073a8b01968aa286822710f0ec78600",
          "url": "https://github.com/sheeki03/tirith/commit/b6cfc0759b3205c3196ee0f26772f75e9213e640"
        },
        "date": 1794427769243,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 532,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 126,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 184609,
            "range": "± 1597",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 718718,
            "range": "± 7399",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 1074525,
            "range": "± 17290",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 545587,
            "range": "± 8321",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 35462,
            "range": "± 582",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 95,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 86,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 184519,
            "range": "± 610",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 21625,
            "range": "± 924",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 36832,
            "range": "± 271",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 48501,
            "range": "± 452",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 20865,
            "range": "± 207",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 683392,
            "range": "± 8610",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 7187,
            "range": "± 106",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1661,
            "range": "± 24",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2609,
            "range": "± 26",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21760,
            "range": "± 112",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 918519,
            "range": "± 7288",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 164534,
            "range": "± 2180",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 797179,
            "range": "± 4852",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1065,
            "range": "± 8",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "816ea3c42c75163a6aaefcab6c13af42d3dc298b",
          "message": "Merge pull request #312 from sheeki03/owner/0.5.1-followup\n\ntest: make two tests right on Windows and raise the allocation limits for 0.5.1",
          "timestamp": "2026-12-25T12:05:42+05:30",
          "tree_id": "63809ac3de09a896d4c7daaf99e4da9977361d67",
          "url": "https://github.com/sheeki03/tirith/commit/816ea3c42c75163a6aaefcab6c13af42d3dc298b"
        },
        "date": 1798181219464,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 411,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 118,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 162338,
            "range": "± 2857",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 640085,
            "range": "± 7787",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 981458,
            "range": "± 17301",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 480359,
            "range": "± 7688",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 32163,
            "range": "± 857",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 69,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 75,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 162522,
            "range": "± 1826",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 18526,
            "range": "± 236",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 32201,
            "range": "± 381",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 45485,
            "range": "± 788",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 17901,
            "range": "± 712",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 636364,
            "range": "± 7570",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6644,
            "range": "± 69",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1623,
            "range": "± 111",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2352,
            "range": "± 30",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 19273,
            "range": "± 495",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 845767,
            "range": "± 15925",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 139588,
            "range": "± 2144",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 727241,
            "range": "± 24173",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1116,
            "range": "± 14",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "5b59e039df211ada4d5bdd93739f3340ca7b5eae",
          "message": "Merge pull request #308 from sheeki03/owner/folder-lockout-2af0abb5\n\nfix(shell): keep a shell usable after its folder is deleted or renamed",
          "timestamp": "2026-12-25T16:24:52+05:30",
          "tree_id": "23b825632cd4a0eb161e58af8b668ff96b21dc4a",
          "url": "https://github.com/sheeki03/tirith/commit/5b59e039df211ada4d5bdd93739f3340ca7b5eae"
        },
        "date": 1798197128955,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 388,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 98,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 151989,
            "range": "± 814",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 512933,
            "range": "± 3781",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 810760,
            "range": "± 3988",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 380851,
            "range": "± 3305",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 18896,
            "range": "± 165",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 64,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 71,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 135292,
            "range": "± 1641",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 16720,
            "range": "± 217",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 28962,
            "range": "± 267",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 41577,
            "range": "± 560",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 15782,
            "range": "± 224",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 507042,
            "range": "± 7353",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 5835,
            "range": "± 73",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1541,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2125,
            "range": "± 41",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 17337,
            "range": "± 200",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 761252,
            "range": "± 9852",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 117038,
            "range": "± 10577",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 354646,
            "range": "± 10654",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1037,
            "range": "± 15",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "35e4142ff9491e2b9b91e6fe60b9a3a96e59094c",
          "message": "Merge pull request #317 from sheeki03/owner/dependencies-5b59e039\n\ndeps: update dependencies within the Rust minimum",
          "timestamp": "2026-12-25T20:11:44+05:30",
          "tree_id": "00b6e8eebdff32fa60aefaa9c8262747de8ed64a",
          "url": "https://github.com/sheeki03/tirith/commit/35e4142ff9491e2b9b91e6fe60b9a3a96e59094c"
        },
        "date": 1798211146819,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 294,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 82,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 98702,
            "range": "± 1570",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 527756,
            "range": "± 7829",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 897524,
            "range": "± 13505",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 362401,
            "range": "± 10403",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 20951,
            "range": "± 316",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 69,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 88,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 86649,
            "range": "± 1266",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 18289,
            "range": "± 466",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 33102,
            "range": "± 428",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 30445,
            "range": "± 414",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 17920,
            "range": "± 304",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 443667,
            "range": "± 5627",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6960,
            "range": "± 76",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1310,
            "range": "± 18",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2108,
            "range": "± 56",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 18401,
            "range": "± 267",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 783296,
            "range": "± 11977",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 143285,
            "range": "± 2213",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 395409,
            "range": "± 11001",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1053,
            "range": "± 14",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "2a0884d9819c3aea17f6dbcaace5f22383a43e1d",
          "message": "Merge pull request #322 from sheeki03/owner/fish-paste-35e4142f\n\nfix(fish): put a Ctrl-V paste into the command line",
          "timestamp": "2026-12-25T22:23:29+05:30",
          "tree_id": "7ab70a22590eefb8790098f391d1d14cb648268e",
          "url": "https://github.com/sheeki03/tirith/commit/2a0884d9819c3aea17f6dbcaace5f22383a43e1d"
        },
        "date": 1798218221288,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 223,
            "range": "± 12",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 59,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 71685,
            "range": "± 2631",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 369525,
            "range": "± 2099",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 630432,
            "range": "± 2963",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 261264,
            "range": "± 10016",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 15619,
            "range": "± 83",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 60,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 59,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 63146,
            "range": "± 6823",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 13204,
            "range": "± 63",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 24269,
            "range": "± 1958",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 22417,
            "range": "± 1620",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 15443,
            "range": "± 988",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 313697,
            "range": "± 9385",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 5095,
            "range": "± 369",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 945,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 1513,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 13241,
            "range": "± 1031",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 542518,
            "range": "± 4386",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 103409,
            "range": "± 5282",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 278010,
            "range": "± 15388",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 812,
            "range": "± 55",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "673ccb7e4e142833ed4c87a194818836776f6b38",
          "message": "Merge pull request #321 from sheeki03/owner/command-forms-35e4142f\n\nfix(rules): recognize more ways to write a dangerous command",
          "timestamp": "2026-12-25T23:41:48+05:30",
          "tree_id": "958d2c2a6418748d213d46ccf1fe0859bc43198d",
          "url": "https://github.com/sheeki03/tirith/commit/673ccb7e4e142833ed4c87a194818836776f6b38"
        },
        "date": 1798222823396,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 213,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 60,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 71294,
            "range": "± 160",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 416279,
            "range": "± 45597",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 641008,
            "range": "± 3371",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 262637,
            "range": "± 2065",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 15452,
            "range": "± 42",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 60,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 61,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 63274,
            "range": "± 4619",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 13093,
            "range": "± 131",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 23908,
            "range": "± 132",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 22407,
            "range": "± 75",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 13008,
            "range": "± 31",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 313529,
            "range": "± 27108",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 5004,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 899,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 1461,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 13273,
            "range": "± 566",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 562358,
            "range": "± 37220",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 102550,
            "range": "± 7192",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 275276,
            "range": "± 1275",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 759,
            "range": "± 67",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "a9c3f8068af083ba60c55435d25b986c40390942",
          "message": "Merge pull request #323 from sheeki03/owner/busy-test-file\n\ntest(setup): wait while a freshly written hook is busy",
          "timestamp": "2026-12-26T00:24:54+05:30",
          "tree_id": "1695d7b1096e3cec2b98b2533842117196078d13",
          "url": "https://github.com/sheeki03/tirith/commit/a9c3f8068af083ba60c55435d25b986c40390942"
        },
        "date": 1798225498032,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 537,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 124,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 197942,
            "range": "± 2500",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 695835,
            "range": "± 3140",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 1089095,
            "range": "± 27968",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 522241,
            "range": "± 4837",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 24336,
            "range": "± 166",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 92,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 86,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 171458,
            "range": "± 2938",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 20507,
            "range": "± 135",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 35273,
            "range": "± 901",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 46973,
            "range": "± 697",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 20032,
            "range": "± 83",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 609505,
            "range": "± 4112",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 7209,
            "range": "± 109",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1548,
            "range": "± 25",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2601,
            "range": "± 17",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21378,
            "range": "± 124",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 913158,
            "range": "± 6709",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 163156,
            "range": "± 1561",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 469131,
            "range": "± 2665",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1002,
            "range": "± 6",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "1099571d5bdf6e327060c4a4cb30bd13d59b27ef",
          "message": "Merge pull request #324 from sheeki03/release/v0.5.3\n\nchore(release): prepare v0.5.3",
          "timestamp": "2026-12-26T13:37:46+05:30",
          "tree_id": "3d42d874c5ba54b1abae40e77540c5a063ba23d8",
          "url": "https://github.com/sheeki03/tirith/commit/1099571d5bdf6e327060c4a4cb30bd13d59b27ef"
        },
        "date": 1798273081401,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 544,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 123,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 197085,
            "range": "± 772",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 669763,
            "range": "± 3052",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 1071476,
            "range": "± 28182",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 507197,
            "range": "± 5574",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 25237,
            "range": "± 41",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 74,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 81,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 168777,
            "range": "± 791",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 19639,
            "range": "± 254",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 34206,
            "range": "± 311",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 48490,
            "range": "± 167",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 19135,
            "range": "± 293",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 609479,
            "range": "± 3138",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 7067,
            "range": "± 39",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1648,
            "range": "± 60",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2661,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 20919,
            "range": "± 61",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 954216,
            "range": "± 7546",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 150476,
            "range": "± 1403",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 460744,
            "range": "± 3839",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1135,
            "range": "± 9",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "9c3189ca95ebff8cb616826c041544511a490e54",
          "message": "Merge pull request #325 from sheeki03/owner/threatdb-false-blocks\n\nfix(threatdb): stop blocking every version of packages people use",
          "timestamp": "2026-12-26T15:21:48+05:30",
          "tree_id": "aa4bc35f5c7301757e0a432083a76201b18e5fc0",
          "url": "https://github.com/sheeki03/tirith/commit/9c3189ca95ebff8cb616826c041544511a490e54"
        },
        "date": 1798279209939,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 215,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 62,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 71413,
            "range": "± 4281",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 370774,
            "range": "± 8424",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 636798,
            "range": "± 5758",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 259798,
            "range": "± 1576",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 15488,
            "range": "± 143",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 59,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 68,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 63046,
            "range": "± 159",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 13257,
            "range": "± 57",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 23915,
            "range": "± 36",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 26069,
            "range": "± 1819",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 13054,
            "range": "± 66",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 309442,
            "range": "± 1108",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 5020,
            "range": "± 60",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 906,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 1524,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 13279,
            "range": "± 32",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 535454,
            "range": "± 26608",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 104113,
            "range": "± 1712",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 270094,
            "range": "± 890",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 759,
            "range": "± 2",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "cf4b4a8ddd6c1e6d44868d26ae5b84c752c6f55e",
          "message": "Merge pull request #327 from sheeki03/owner/threatdb-more-sources\n\nfeat(threatdb): add four threat sources and adopt tested updates every night",
          "timestamp": "2026-12-26T16:53:34+05:30",
          "tree_id": "ab1dc3325ba7dafcfdb764cfe72cd3754f402984",
          "url": "https://github.com/sheeki03/tirith/commit/cf4b4a8ddd6c1e6d44868d26ae5b84c752c6f55e"
        },
        "date": 1798284828188,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 502,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 123,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 197589,
            "range": "± 2638",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 670693,
            "range": "± 5531",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 1065198,
            "range": "± 22898",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 498933,
            "range": "± 10237",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 25282,
            "range": "± 412",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 93,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 89,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 168101,
            "range": "± 1419",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 19968,
            "range": "± 267",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 34496,
            "range": "± 271",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 48754,
            "range": "± 288",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 19298,
            "range": "± 325",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 603544,
            "range": "± 4396",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6983,
            "range": "± 53",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1711,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2688,
            "range": "± 13",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 20766,
            "range": "± 179",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 939977,
            "range": "± 5480",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 150704,
            "range": "± 3397",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 458471,
            "range": "± 1804",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1132,
            "range": "± 11",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "0fd25b0f62ddcde1fd103a304f52b288b02d3f03",
          "message": "Merge pull request #328 from sheeki03/owner/late-package-lookups\n\nFinish late package lookups in the background and read Cargo versions correctly",
          "timestamp": "2026-12-26T22:10:51+05:30",
          "tree_id": "01c022384776cd0beae4bcf53c1565bb0abdffa0",
          "url": "https://github.com/sheeki03/tirith/commit/0fd25b0f62ddcde1fd103a304f52b288b02d3f03"
        },
        "date": 1798303849604,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 290,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 90,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 100617,
            "range": "± 1131",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 535622,
            "range": "± 5834",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 924715,
            "range": "± 25721",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 364043,
            "range": "± 3018",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 21226,
            "range": "± 310",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 69,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 83,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 88091,
            "range": "± 368",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 18436,
            "range": "± 107",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 32825,
            "range": "± 225",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 31069,
            "range": "± 331",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 17899,
            "range": "± 72",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 442302,
            "range": "± 4044",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6969,
            "range": "± 140",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1256,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2138,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 18307,
            "range": "± 75",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 763633,
            "range": "± 4822",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 140409,
            "range": "± 2695",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 397131,
            "range": "± 1774",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1034,
            "range": "± 2",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "99319fba8483a25df24de71d583f750cb7bdef39",
          "message": "Merge pull request #329 from sheeki03/owner/everyday-commands\n\nAllow everyday commands that were refused and catch more dangerous ones",
          "timestamp": "2026-12-26T23:51:53+05:30",
          "tree_id": "c3f44ce629d411f1ff8662d65cc3c2d21f3d7c5f",
          "url": "https://github.com/sheeki03/tirith/commit/99319fba8483a25df24de71d583f750cb7bdef39"
        },
        "date": 1798309917385,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 580,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 131,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 197777,
            "range": "± 938",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 701982,
            "range": "± 3344",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 1105072,
            "range": "± 8979",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 527510,
            "range": "± 16378",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 24530,
            "range": "± 2150",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 93,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 95,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 170036,
            "range": "± 1130",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 20894,
            "range": "± 94",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 37039,
            "range": "± 1103",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 47205,
            "range": "± 405",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 20602,
            "range": "± 147",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 607690,
            "range": "± 3720",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 7355,
            "range": "± 54",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1550,
            "range": "± 10",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2549,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21357,
            "range": "± 93",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 918404,
            "range": "± 7735",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 166582,
            "range": "± 1083",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 465235,
            "range": "± 9631",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1001,
            "range": "± 5",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "b591323c1a9cd9f8d3d7562ecb26eeba1ad2697e",
          "message": "Merge pull request #330 from sheeki03/owner/online-package-checks\n\nLook for known vulnerabilities online and check more install commands",
          "timestamp": "2026-12-27T00:34:48+05:30",
          "tree_id": "5837afebfcdb61f55126bb1f314105502a56dd99",
          "url": "https://github.com/sheeki03/tirith/commit/b591323c1a9cd9f8d3d7562ecb26eeba1ad2697e"
        },
        "date": 1798312423120,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 253,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 68,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 68837,
            "range": "± 197",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 399445,
            "range": "± 4802",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 702966,
            "range": "± 2283",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 279452,
            "range": "± 1662",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 16835,
            "range": "± 218",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 63,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 54,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 60048,
            "range": "± 299",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 14657,
            "range": "± 98",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 26229,
            "range": "± 87",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 24758,
            "range": "± 67",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 14521,
            "range": "± 53",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 339152,
            "range": "± 1704",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 5660,
            "range": "± 17",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 960,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 1603,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 14424,
            "range": "± 568",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 562739,
            "range": "± 3327",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 114329,
            "range": "± 2331",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 295972,
            "range": "± 1266",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 825,
            "range": "± 3",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "c6cd019c5c80ea6a5d8d304eb7031de0028878c8",
          "message": "Merge pull request #331 from sheeki03/owner/dashboard-onboarding\n\nLead new users to a working setup, and prepare 0.5.4",
          "timestamp": "2026-12-27T04:35:09+05:30",
          "tree_id": "a401c529089eda09e682dd9f0e72bd776b61f114",
          "url": "https://github.com/sheeki03/tirith/commit/c6cd019c5c80ea6a5d8d304eb7031de0028878c8"
        },
        "date": 1798326856354,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 250,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 73,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 68844,
            "range": "± 331",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 393865,
            "range": "± 2211",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 690103,
            "range": "± 2567",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 278987,
            "range": "± 1762",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 16832,
            "range": "± 128",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 63,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 66,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 60184,
            "range": "± 235",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 14366,
            "range": "± 70",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 25901,
            "range": "± 110",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 24483,
            "range": "± 77",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 14190,
            "range": "± 180",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 342011,
            "range": "± 2697",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 5643,
            "range": "± 22",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1019,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 1609,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 15136,
            "range": "± 47",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 598315,
            "range": "± 5851",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 114335,
            "range": "± 374",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 301992,
            "range": "± 4582",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 808,
            "range": "± 18",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "5de11a24a9d0d69170098a0461243eb285302235",
          "message": "Merge pull request #333 from sheeki03/owner/exec-registration\n\nfix: keep full protection after exec zsh and after upgrades with open terminals",
          "timestamp": "2026-12-27T12:58:20+05:30",
          "tree_id": "54ad7f565b35a8cb42e4d0249a0c65c7958e1325",
          "url": "https://github.com/sheeki03/tirith/commit/5de11a24a9d0d69170098a0461243eb285302235"
        },
        "date": 1798357032075,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 244,
            "range": "± 6",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 74,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 144614,
            "range": "± 1619",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 378186,
            "range": "± 25867",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 565787,
            "range": "± 12046",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 264910,
            "range": "± 22947",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 14527,
            "range": "± 370",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 33,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 44,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 124374,
            "range": "± 3280",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 11168,
            "range": "± 343",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 20282,
            "range": "± 232",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 33434,
            "range": "± 1248",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 11205,
            "range": "± 1268",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 388375,
            "range": "± 41202",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 4264,
            "range": "± 106",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 901,
            "range": "± 14",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 1437,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 11723,
            "range": "± 278",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 475456,
            "range": "± 29925",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 86986,
            "range": "± 1829",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 254254,
            "range": "± 3511",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 829,
            "range": "± 13",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "7bb5c073a245183f6c72d221c613a8d565090a75",
          "message": "Merge pull request #334 from sheeki03/owner/android-termux\n\nAndroid: protect the shell in Termux, with a download for ARM devices",
          "timestamp": "2026-12-27T17:21:57+05:30",
          "tree_id": "a1ee2d4dad7b3cd7f029d242e5bd03a57b2392b1",
          "url": "https://github.com/sheeki03/tirith/commit/7bb5c073a245183f6c72d221c613a8d565090a75"
        },
        "date": 1798372852306,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 255,
            "range": "± 4",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 72,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 69393,
            "range": "± 441",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 403215,
            "range": "± 2071",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 689431,
            "range": "± 3165",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 281887,
            "range": "± 2296",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 16786,
            "range": "± 55",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 61,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 54,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 59838,
            "range": "± 154",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 14648,
            "range": "± 43",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 26045,
            "range": "± 62",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 24614,
            "range": "± 200",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 14501,
            "range": "± 47",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 337299,
            "range": "± 1482",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 5558,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 972,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 1620,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 14990,
            "range": "± 35",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 581366,
            "range": "± 4314",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 114692,
            "range": "± 539",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 299991,
            "range": "± 1448",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 831,
            "range": "± 3",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "efc6e54040374f1f96e81b29c14a9990760d081c",
          "message": "Merge pull request #335 from sheeki03/release/v0.5.5\n\nRelease 0.5.5",
          "timestamp": "2026-12-29T19:38:34+05:30",
          "tree_id": "2153f422b3e6e624a1f00458f23ea68d5883dde1",
          "url": "https://github.com/sheeki03/tirith/commit/efc6e54040374f1f96e81b29c14a9990760d081c"
        },
        "date": 1798553885756,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 436,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 107,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 166714,
            "range": "± 2625",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 588719,
            "range": "± 9544",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 941723,
            "range": "± 16507",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 433876,
            "range": "± 7233",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 22192,
            "range": "± 305",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 65,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 70,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 150333,
            "range": "± 2372",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 17341,
            "range": "± 394",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 30637,
            "range": "± 404",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 42850,
            "range": "± 685",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 16479,
            "range": "± 250",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 533815,
            "range": "± 8697",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 6295,
            "range": "± 273",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1334,
            "range": "± 20",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2263,
            "range": "± 33",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 18329,
            "range": "± 277",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 791985,
            "range": "± 13925",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 131801,
            "range": "± 1948",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 381592,
            "range": "± 7003",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 1000,
            "range": "± 17",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "8299c0b84f17867f8dd99eaf3e721c06bf69aad2",
          "message": "Merge pull request #336 from sheeki03/fix/threatdb-verified-resume\n\nRecover daily Threat DB updates after a failed fresh-install check",
          "timestamp": "2026-12-29T19:51:25+05:30",
          "tree_id": "3b65b8e558368b9c1599cf87f38c723477cf1ce8",
          "url": "https://github.com/sheeki03/tirith/commit/8299c0b84f17867f8dd99eaf3e721c06bf69aad2"
        },
        "date": 1798554631443,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 244,
            "range": "± 9",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 70,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 69394,
            "range": "± 210",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 402766,
            "range": "± 1951",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 698283,
            "range": "± 4842",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 283208,
            "range": "± 1108",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 16729,
            "range": "± 73",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 63,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 64,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 60121,
            "range": "± 140",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 14465,
            "range": "± 30",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 25900,
            "range": "± 292",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 24318,
            "range": "± 44",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 14266,
            "range": "± 36",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 340932,
            "range": "± 1550",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 5515,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 962,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 1555,
            "range": "± 5",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 14381,
            "range": "± 19",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 564068,
            "range": "± 3157",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 113010,
            "range": "± 456",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 290108,
            "range": "± 1091",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 824,
            "range": "± 2",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "36009418+sheeki03@users.noreply.github.com",
            "name": "Sheeki",
            "username": "sheeki03"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "9c98feda1db8c8df4c27c99a6c18f977d5d9a46a",
          "message": "Merge pull request #337 from sheeki03/fix/qualify-cli-build-script\n\nVerify the CLI build script in Rust 1.89 release checks",
          "timestamp": "2026-12-29T21:27:59+05:30",
          "tree_id": "3cce17350af643d5c0147322de96b5bb379d0080",
          "url": "https://github.com/sheeki03/tirith/commit/9c98feda1db8c8df4c27c99a6c18f977d5d9a46a"
        },
        "date": 1798560500152,
        "tool": "cargo",
        "benches": [
          {
            "name": "tier1_no_match",
            "value": 557,
            "range": "± 11",
            "unit": "ns/iter"
          },
          {
            "name": "tier1_match",
            "value": 122,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_clean_command",
            "value": 199097,
            "range": "± 5334",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_with_url",
            "value": 700677,
            "range": "± 3771",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_complex_pipeline",
            "value": 1112176,
            "range": "± 14233",
            "unit": "ns/iter"
          },
          {
            "name": "paste_analysis",
            "value": 530991,
            "range": "± 6008",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_obfuscated_output",
            "value": 24443,
            "range": "± 346",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_clean",
            "value": 84,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_ansi",
            "value": 82,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "web3_clean_command_full_analysis",
            "value": 171779,
            "range": "± 1513",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_benign",
            "value": 21018,
            "range": "± 382",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing",
            "value": 36705,
            "range": "± 494",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_with_cwd",
            "value": 46839,
            "range": "± 869",
            "unit": "ns/iter"
          },
          {
            "name": "web3_parse_state_changing_no_cwd_baseline",
            "value": 20069,
            "range": "± 99",
            "unit": "ns/iter"
          },
          {
            "name": "full_analysis_web3_with_cwd",
            "value": 617010,
            "range": "± 3874",
            "unit": "ns/iter"
          },
          {
            "name": "npm_command_extract",
            "value": 7599,
            "range": "± 103",
            "unit": "ns/iter"
          },
          {
            "name": "task_envelope_decide",
            "value": 1544,
            "range": "± 28",
            "unit": "ns/iter"
          },
          {
            "name": "web3_guard_merge_repo_scoped",
            "value": 2614,
            "range": "± 15",
            "unit": "ns/iter"
          },
          {
            "name": "workflow_artifact_model",
            "value": 21541,
            "range": "± 182",
            "unit": "ns/iter"
          },
          {
            "name": "byte_scan_hostile_64k",
            "value": 923247,
            "range": "± 10074",
            "unit": "ns/iter"
          },
          {
            "name": "effect_inference_mixed_shell",
            "value": 167812,
            "range": "± 2657",
            "unit": "ns/iter"
          },
          {
            "name": "verdict_json_serialization",
            "value": 467269,
            "range": "± 2774",
            "unit": "ns/iter"
          },
          {
            "name": "task_decision_projection",
            "value": 978,
            "range": "± 13",
            "unit": "ns/iter"
          }
        ]
      }
    ]
  }
}