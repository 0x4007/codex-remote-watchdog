// Synthetic Mac run_scope responses from Rust 992fd045. The fixture root is substituted at test time.
constexpr std::string_view rust_account_wire = R"oracle(
{
  "paths": [
    [
      "primary",
      ".codex",
      ".codex/auth.json",
      ".codex/app-server-control/app-server-control.sock"
    ],
    [
      "pavlovcik",
      ".codex-pavlovcik",
      ".codex-pavlovcik/auth.json",
      ".codex-pavlovcik/app-server-control/app-server-control.sock"
    ]
  ],
  "records": {
    "adopt": {
      "socketProfiles": [],
      "stdoutSha256": "46cbec09c61013e8caed5cc05bbaa3dfb6d2f0a74341be66062535419852b1b4",
      "usageProfiles": [],
      "wire": {
        "detail": "consumer adoption precondition failed",
        "ok": false,
        "op": "adopt"
      }
    },
    "cycle": {
      "socketProfiles": [
        "primary"
      ],
      "stdoutSha256": "0c8b138e332fcd5c13b8f41043d014834c813cd7599acd7ff3e7acf0c2825a48",
      "usageProfiles": [],
      "wire": {
        "accessSharing": "access-only-v1",
        "authHealthCause": "read_inconclusive",
        "capacityRead": {
          "error": "denied",
          "kind": "runtime"
        },
        "credentialPolicy": "host-local",
        "gateway": {
          "applicable": false,
          "auth": null,
          "detail": "not the Mac host",
          "fingerprint": null,
          "jobFailedOrNotRunning": null,
          "listener": "unknown",
          "plistTrusted": null,
          "reachable": null,
          "recoveryEligible": false,
          "staleDefinition": null,
          "status": "not_applicable"
        },
        "host": "mac",
        "identityRead": {
          "error": "denied",
          "kind": "runtime"
        },
        "ok": false,
        "op": "cycle",
        "pool": {
          "accountCount": 1,
          "authHealth": {
            "detail": "gateway account health read was inconclusive",
            "slots": [],
            "state": "unknown"
          },
          "deadSlots": [],
          "detail": null,
          "empty": false,
          "slots": [
            {
              "expired": false,
              "nativeOwnerCodexHome": null,
              "refreshRecommended": null,
              "refreshSha256": "e66e7fe81d92687835b7976a6ab259a848a5c612486b74395142d330c82dd07d",
              "slot": 1
            }
          ],
          "source": null,
          "state": "ok"
        },
        "poolLineage": [
          {
            "profile": "primary",
            "slot": 1
          },
          {
            "profile": "pavlovcik",
            "slot": 1
          }
        ],
        "profiles": [
          {
            "accessExpiresMs": 4102444800000,
            "accessOwner": null,
            "accountIdHash": "796f14f10e4c5ea9",
            "authMode": "chatgpt",
            "exists": true,
            "hasRefreshToken": true,
            "lastRefreshMs": 1799910000000,
            "leafSha256": "98b3df638a954558106dc65338208ee1319fbe6084ee8a218c5ac7a7cc23efd2",
            "mode": "600",
            "profile": "primary",
            "sha256": "3bac70fabff29cbce1d54521bbe990effc1ef53baa784b0a1da21451b3cac8d5",
            "sizeBytes": 365,
            "userIdHash": "a2b6903fb1cee718"
          },
          {
            "accessExpiresMs": 4102444800000,
            "accessOwner": null,
            "accountIdHash": "796f14f10e4c5ea9",
            "authMode": "chatgpt",
            "exists": true,
            "hasRefreshToken": true,
            "lastRefreshMs": 1799996400000,
            "leafSha256": "be21c0eb8852ac1785098921c2379cefb656b6c6bc97350fae05252e37cd7837",
            "mode": "600",
            "profile": "pavlovcik",
            "sha256": "222276547e81457253808d2a92e33561a861255ba9ba415822d736e5af316053",
            "sizeBytes": 365,
            "userIdHash": "a2b6903fb1cee718"
          }
        ],
        "report": {
          "account": null,
          "appServerVersion": null,
          "catalog": null,
          "codexPath": "$FIXTURE_HOME/.local/bin/codex",
          "codexVersion": "1.2.3",
          "daemonCredential": {
            "credentialMtimeMs": 1799999990000,
            "daemonStartedMs": null,
            "stale": false
          },
          "detail": "control socket absent",
          "initializeMs": null,
          "managedCodexVersion": "1.2.3",
          "rateLimits": null,
          "remoteControl": null,
          "socketPresent": false,
          "status": "daemon_down",
          "threads": null
        },
        "validations": [],
        "verbs": [
          "inspect",
          "probe",
          "cycle",
          "validate",
          "validate-all",
          "refresh-profile",
          "adopt",
          "export",
          "import",
          "recover",
          "restart-daemon",
          "logs",
          "update",
          "config-ensure",
          "gateway-reload",
          "gateway-pool",
          "gateway-pool-repair",
          "gateway-ensure",
          "gateway-restart"
        ]
      }
    },
    "export": {
      "socketProfiles": [],
      "stdoutSha256": "ed0b45ea5789170fdc467cfc7790655f57e5c2084fed1911c44f02ccb496e69e",
      "usageProfiles": [
        "primary"
      ],
      "wire": {
        "access": {
          "accountIdHash": "796f14f10e4c5ea9",
          "auth": {
            "OPENAI_API_KEY": null,
            "auth_mode": "chatgptAuthTokens",
            "last_refresh": "2027-01-14T07:00:00.000Z",
            "tokens": {
              "access_token": "e30.eyJleHAiOjQxMDI0NDQ4MDAsImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6eyJjaGF0Z3B0X2FjY291bnRfaWQiOiJmYWJyaWNhdGVkLWFjY291bnQiLCJjaGF0Z3B0X3VzZXJfaWQiOiJmYWJyaWNhdGVkLXVzZXIifX0.fabricated",
              "account_id": "fabricated-account",
              "id_token": "e30.eyJleHAiOjQxMDI0NDQ4MDAsImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6eyJjaGF0Z3B0X2FjY291bnRfaWQiOiJmYWJyaWNhdGVkLWFjY291bnQiLCJjaGF0Z3B0X3VzZXJfaWQiOiJmYWJyaWNhdGVkLXVzZXIifX0.fabricated",
              "refresh_token": ""
            }
          },
          "leafSha256": "98b3df638a954558106dc65338208ee1319fbe6084ee8a218c5ac7a7cc23efd2",
          "op": "import",
          "ownerHost": "vps",
          "ownerProfile": "primary",
          "sharing": "access-only-v1",
          "sourceSha256": "3bac70fabff29cbce1d54521bbe990effc1ef53baa784b0a1da21451b3cac8d5",
          "userIdHash": "a2b6903fb1cee718"
        },
        "ok": true,
        "op": "export",
        "profile": "primary",
        "sharing": "access-only-v1"
      }
    },
    "gateway-pool-repair": {
      "socketProfiles": [],
      "stdoutSha256": "fc2c4bf1562dfa7a0241610c11ede4a7c64ef1746ee236bf463574c9a33ad37c",
      "usageProfiles": [],
      "wire": {
        "after": {
          "accountCount": 1,
          "authHealth": {
            "detail": "gateway account health read was inconclusive",
            "slots": [],
            "state": "unknown"
          },
          "deadSlots": [],
          "detail": null,
          "empty": false,
          "slots": [
            {
              "expired": false,
              "nativeOwnerCodexHome": null,
              "refreshRecommended": null,
              "refreshSha256": "e66e7fe81d92687835b7976a6ab259a848a5c612486b74395142d330c82dd07d",
              "slot": 1
            }
          ],
          "source": null,
          "state": "ok"
        },
        "applicable": true,
        "before": {
          "accountCount": 1,
          "authHealth": {
            "detail": "gateway account health read was inconclusive",
            "slots": [],
            "state": "unknown"
          },
          "deadSlots": [],
          "detail": null,
          "empty": false,
          "slots": [
            {
              "expired": false,
              "nativeOwnerCodexHome": null,
              "refreshRecommended": null,
              "refreshSha256": "e66e7fe81d92687835b7976a6ab259a848a5c612486b74395142d330c82dd07d",
              "slot": 1
            }
          ],
          "source": null,
          "state": "ok"
        },
        "detail": "no bound external consumer",
        "host": "mac",
        "ok": false,
        "op": "gateway-pool-repair",
        "repair": {
          "attempted": false,
          "detail": "no bound external consumer",
          "ok": false
        }
      }
    },
    "import": {
      "socketProfiles": [],
      "stdoutSha256": "dfcc18d5da0ced1fead9b0c224b689ecf49ccd0c9bcae6422e2f92169e7c1e3c",
      "usageProfiles": [],
      "wire": {
        "detail": "independent managed destination preserved",
        "ok": false,
        "op": "import"
      }
    },
    "inspect": {
      "socketProfiles": [
        "primary"
      ],
      "stdoutSha256": "4bb5cd2486b52e499e1715fd2dcd1adc84accb6a18f7acb2edcdd742feb28034",
      "usageProfiles": [],
      "wire": {
        "accessSharing": "access-only-v1",
        "host": "mac",
        "ok": true,
        "op": "inspect",
        "profiles": [
          {
            "accessExpiresMs": 4102444800000,
            "accessOwner": null,
            "accountIdHash": "796f14f10e4c5ea9",
            "authMode": "chatgpt",
            "exists": true,
            "hasRefreshToken": true,
            "lastRefreshMs": 1799910000000,
            "leafSha256": "98b3df638a954558106dc65338208ee1319fbe6084ee8a218c5ac7a7cc23efd2",
            "mode": "600",
            "profile": "primary",
            "sha256": "3bac70fabff29cbce1d54521bbe990effc1ef53baa784b0a1da21451b3cac8d5",
            "sizeBytes": 365,
            "userIdHash": "a2b6903fb1cee718"
          },
          {
            "accessExpiresMs": 4102444800000,
            "accessOwner": null,
            "accountIdHash": "796f14f10e4c5ea9",
            "authMode": "chatgpt",
            "exists": true,
            "hasRefreshToken": true,
            "lastRefreshMs": 1799996400000,
            "leafSha256": "be21c0eb8852ac1785098921c2379cefb656b6c6bc97350fae05252e37cd7837",
            "mode": "600",
            "profile": "pavlovcik",
            "sha256": "222276547e81457253808d2a92e33561a861255ba9ba415822d736e5af316053",
            "sizeBytes": 365,
            "userIdHash": "a2b6903fb1cee718"
          }
        ],
        "socketPresent": false,
        "verbs": [
          "inspect",
          "probe",
          "cycle",
          "validate",
          "validate-all",
          "refresh-profile",
          "adopt",
          "export",
          "import",
          "recover",
          "restart-daemon",
          "logs",
          "update",
          "config-ensure",
          "gateway-reload",
          "gateway-pool",
          "gateway-pool-repair",
          "gateway-ensure",
          "gateway-restart"
        ]
      }
    },
    "probe": {
      "socketProfiles": [
        "primary"
      ],
      "stdoutSha256": "a8f623de415c5f09dceeb120ca9cf99e361aedac258e5aa228b5e48bc3369b65",
      "usageProfiles": [],
      "wire": {
        "host": "mac",
        "ok": false,
        "op": "probe",
        "report": {
          "account": null,
          "appServerVersion": null,
          "catalog": null,
          "codexPath": "$FIXTURE_HOME/.local/bin/codex",
          "codexVersion": "1.2.3",
          "daemonCredential": {
            "credentialMtimeMs": 1799999990000,
            "daemonStartedMs": null,
            "stale": false
          },
          "detail": "control socket absent",
          "initializeMs": null,
          "managedCodexVersion": "1.2.3",
          "rateLimits": null,
          "remoteControl": null,
          "socketPresent": false,
          "status": "daemon_down",
          "threads": null
        }
      }
    },
    "refresh-pavlovcik": {
      "socketProfiles": [],
      "stdoutSha256": "4e4cb973e1f95b0b804570626e0ca6923d362b08609c969bb14beb2d00c1b24b",
      "usageProfiles": [],
      "wire": {
        "detail": "rotated within the freshness window",
        "mode": null,
        "ok": true,
        "op": "refresh-profile",
        "profile": "pavlovcik",
        "result": "fresh"
      }
    },
    "refresh-primary": {
      "socketProfiles": [
        "primary"
      ],
      "stdoutSha256": "f4e19776c4d126c0e6dc4efce79e62d434051b3c0a9ee6c81a25fd2a45e12b09",
      "usageProfiles": [],
      "wire": {
        "detail": "dormant owner refresh deferred: generation-bound shutdown unavailable",
        "mode": null,
        "ok": false,
        "op": "refresh-profile",
        "profile": "primary",
        "result": "deferred"
      }
    },
    "restart-daemon": {
      "socketProfiles": [],
      "stdoutSha256": "c1a9affdc963b90f3213dacad5516fa45c6faec38d3b79dee968451a5c9cae66",
      "usageProfiles": [],
      "wire": {
        "detail": "credential-mtime daemon restart requires proven stale evidence",
        "host": "mac",
        "ok": false,
        "op": "restart-daemon"
      }
    },
    "validate-all": {
      "socketProfiles": [],
      "stdoutSha256": "9a11e6bf07fc36db6fd0ea92d0fbf214a93f960442d65f5d07d313262b0564c9",
      "usageProfiles": [
        "primary",
        "pavlovcik"
      ],
      "wire": {
        "ok": true,
        "op": "validate",
        "results": [
          {
            "class": "valid",
            "detail": null,
            "httpStatus": 200,
            "profile": "primary",
            "validatedSha256": "3bac70fabff29cbce1d54521bbe990effc1ef53baa784b0a1da21451b3cac8d5"
          },
          {
            "class": "valid",
            "detail": null,
            "httpStatus": 200,
            "profile": "pavlovcik",
            "validatedSha256": "222276547e81457253808d2a92e33561a861255ba9ba415822d736e5af316053"
          }
        ]
      }
    },
    "validate-pavlovcik": {
      "socketProfiles": [],
      "stdoutSha256": "444b4a22fac6e3a6db744becae026f306a43263b59107aff5fda2b4da71b669c",
      "usageProfiles": [
        "pavlovcik"
      ],
      "wire": {
        "ok": true,
        "op": "validate",
        "result": {
          "class": "valid",
          "detail": null,
          "httpStatus": 200,
          "profile": "pavlovcik",
          "validatedSha256": "222276547e81457253808d2a92e33561a861255ba9ba415822d736e5af316053"
        }
      }
    },
    "validate-primary": {
      "socketProfiles": [],
      "stdoutSha256": "5c6218cf0e106f083e7d92e41606608164e2bb7b3a9df3aadf21b20e5f50f90d",
      "usageProfiles": [
        "primary"
      ],
      "wire": {
        "ok": true,
        "op": "validate",
        "result": {
          "class": "valid",
          "detail": null,
          "httpStatus": 200,
          "profile": "primary",
          "validatedSha256": "3bac70fabff29cbce1d54521bbe990effc1ef53baa784b0a1da21451b3cac8d5"
        }
      }
    }
  }
}
)oracle";
