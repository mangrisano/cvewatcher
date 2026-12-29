window.BENCHMARK_DATA = {
  "lastUpdate": 1798567500329,
  "repoUrl": "https://github.com/mangrisano/cvewatcher",
  "entries": {
    "cvewatcher benchmarks": [
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "6e207ec8cea65e7912bf3c5fb7416d426f47163d",
          "message": "ci: add performance benchmark workflow and badge",
          "timestamp": "2026-07-31T23:29:47+02:00",
          "tree_id": "03e75790e4c0017e5d63520cff79be38d0372f01",
          "url": "https://github.com/mangrisano/cvewatcher/commit/6e207ec8cea65e7912bf3c5fb7416d426f47163d"
        },
        "date": 1785533420434,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 84743.12586311573,
            "unit": "iter/sec",
            "range": "stddev: 0.0000037329806822994703",
            "extra": "mean: 11.800367166244076 usec\nrounds: 20217"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 50577.7974000673,
            "unit": "iter/sec",
            "range": "stddev: 0.000002981595130491001",
            "extra": "mean: 19.771521327630403 usec\nrounds: 15004"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18916.290048006293,
            "unit": "iter/sec",
            "range": "stddev: 0.000002589459615961606",
            "extra": "mean: 52.86448862129794 usec\nrounds: 11293"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "5bf663a85c67a9cff2d3c0019a883a6ac85833b7",
          "message": "ci: pin ruff lint rule set to keep CI stable across ruff versions",
          "timestamp": "2026-07-31T23:36:27+02:00",
          "tree_id": "d9e3c119464b4628708ea50ddaffba35a870e5dc",
          "url": "https://github.com/mangrisano/cvewatcher/commit/5bf663a85c67a9cff2d3c0019a883a6ac85833b7"
        },
        "date": 1785533823746,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 98013.4271369013,
            "unit": "iter/sec",
            "range": "stddev: 0.0000010353722597440356",
            "extra": "mean: 10.202683746618096 usec\nrounds: 20648"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 53954.44028452483,
            "unit": "iter/sec",
            "range": "stddev: 0.000005593946755537745",
            "extra": "mean: 18.534155756719418 usec\nrounds: 16789"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 21904.15090898469,
            "unit": "iter/sec",
            "range": "stddev: 0.000002720462407976836",
            "extra": "mean: 45.653447337683275 usec\nrounds: 12865"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "345b46bf34ee0c5f5d059ae3fa42ec7a7e6a3c98",
          "message": "docs: redesign logo with a distinct cyan bug identity",
          "timestamp": "2026-08-01T00:07:16+02:00",
          "tree_id": "ff3f09aa57ce4ed176386a4b6bd5a2e4e3724c7b",
          "url": "https://github.com/mangrisano/cvewatcher/commit/345b46bf34ee0c5f5d059ae3fa42ec7a7e6a3c98"
        },
        "date": 1785535667352,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 80802.19273559508,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012240584852558532",
            "extra": "mean: 12.375901768807802 usec\nrounds: 22162"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 49190.859956469176,
            "unit": "iter/sec",
            "range": "stddev: 0.000002681411788968925",
            "extra": "mean: 20.328979832532657 usec\nrounds: 16363"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 17977.08442020433,
            "unit": "iter/sec",
            "range": "stddev: 0.0000035081473550434925",
            "extra": "mean: 55.62637281027097 usec\nrounds: 10732"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "f40f32140e655239c3d4f75fb7ff4fdacbec2d85",
          "message": "chore(release): 0.7.0",
          "timestamp": "2026-08-05T11:57:04+02:00",
          "tree_id": "743fea7a6c9b8f2ec0807c5d856efbd64f97cbd7",
          "url": "https://github.com/mangrisano/cvewatcher/commit/f40f32140e655239c3d4f75fb7ff4fdacbec2d85"
        },
        "date": 1785923866632,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 89618.31564507716,
            "unit": "iter/sec",
            "range": "stddev: 0.0000011998340402570694",
            "extra": "mean: 11.158433326959445 usec\nrounds: 20938"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 48519.30550236368,
            "unit": "iter/sec",
            "range": "stddev: 0.000003161200478756015",
            "extra": "mean: 20.610352717255687 usec\nrounds: 15236"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18600.14360276748,
            "unit": "iter/sec",
            "range": "stddev: 0.000002812670390350065",
            "extra": "mean: 53.76302577853281 usec\nrounds: 11560"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "08ee64f8b6281dea22d0f1286e2daa7d7b9770ee",
          "message": "ci: install types-sqlalchemy so pyright resolves ORM attribute types",
          "timestamp": "2026-08-05T12:02:46+02:00",
          "tree_id": "02e50532d1fa9ecabb496d456011942c8e3f3b52",
          "url": "https://github.com/mangrisano/cvewatcher/commit/08ee64f8b6281dea22d0f1286e2daa7d7b9770ee"
        },
        "date": 1785924203894,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 84655.94716043667,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012100476008201214",
            "extra": "mean: 11.812519185507888 usec\nrounds: 22491"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 46743.034883891305,
            "unit": "iter/sec",
            "range": "stddev: 0.0000032799684752610768",
            "extra": "mean: 21.393561682162453 usec\nrounds: 16431"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 17878.939109830866,
            "unit": "iter/sec",
            "range": "stddev: 0.000004318065656408562",
            "extra": "mean: 55.9317302809171 usec\nrounds: 11182"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "aad4a4e86d664005141aff429c3893606aad7d74",
          "message": "chore(release)!: 1.0.0\n\nBREAKING CHANGE: require Python >= 3.13 (dropped 3.12). Docker images now build on python:3.13-slim and CI runs on 3.13 only.",
          "timestamp": "2026-08-05T12:10:26+02:00",
          "tree_id": "2cf90d4bf7a8058b8db4dfb05051a4fd0777e1f8",
          "url": "https://github.com/mangrisano/cvewatcher/commit/aad4a4e86d664005141aff429c3893606aad7d74"
        },
        "date": 1785924666939,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 79947.77015632081,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012449654135196928",
            "extra": "mean: 12.508166244595856 usec\nrounds: 22118"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 47327.132737238186,
            "unit": "iter/sec",
            "range": "stddev: 0.000003017913034316046",
            "extra": "mean: 21.129528500110776 usec\nrounds: 15035"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 17639.98644407621,
            "unit": "iter/sec",
            "range": "stddev: 0.0000034633307767552165",
            "extra": "mean: 56.68938596808366 usec\nrounds: 11203"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "07a12c694f0246af1c708daaa3927233ed614da2",
          "message": "chore(release): 2.0.0",
          "timestamp": "2026-08-05T12:31:59+02:00",
          "tree_id": "b0d128af5a65d98cb8b406e9ab815a4a04a5530f",
          "url": "https://github.com/mangrisano/cvewatcher/commit/07a12c694f0246af1c708daaa3927233ed614da2"
        },
        "date": 1785925951374,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 84670.61657659354,
            "unit": "iter/sec",
            "range": "stddev: 0.000001131574067471115",
            "extra": "mean: 11.810472634215367 usec\nrounds: 22857"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 47342.57397068386,
            "unit": "iter/sec",
            "range": "stddev: 0.0000035094322572126534",
            "extra": "mean: 21.12263690223591 usec\nrounds: 11647"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 17844.126532821003,
            "unit": "iter/sec",
            "range": "stddev: 0.0000038853465376137826",
            "extra": "mean: 56.04084896846496 usec\nrounds: 10276"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "9a8b3ac749c09b3ee2d2afcaf7e286645700ebc8",
          "message": "chore(release): 2.1.0",
          "timestamp": "2026-08-05T12:59:17+02:00",
          "tree_id": "44c27d36723d0c58a9147bc4d87721a538baff46",
          "url": "https://github.com/mangrisano/cvewatcher/commit/9a8b3ac749c09b3ee2d2afcaf7e286645700ebc8"
        },
        "date": 1785927616469,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 87181.01901131963,
            "unit": "iter/sec",
            "range": "stddev: 0.0000010898338135020107",
            "extra": "mean: 11.470386688989715 usec\nrounds: 19698"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 48260.11993538796,
            "unit": "iter/sec",
            "range": "stddev: 0.000005135772247656466",
            "extra": "mean: 20.72104257798839 usec\nrounds: 12025"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18259.46092523013,
            "unit": "iter/sec",
            "range": "stddev: 0.000003266164251021459",
            "extra": "mean: 54.766129410657655 usec\nrounds: 11166"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "d625e859b6ab5cf87798d901e68c871d85461559",
          "message": "feat(osv): derive severity and score from CVSS vectors\n\nOSV.dev findings previously had no score and often UNKNOWN severity. Parse the CVSS vector from the OSV severity[] array (via the cvss library) into a base score and severity band. When the same CVE appears across sources, the merge now keeps the record carrying severity/score.",
          "timestamp": "2026-08-05T13:36:11+02:00",
          "tree_id": "5fb632319fcad77ad753525d51890a26e4890ac7",
          "url": "https://github.com/mangrisano/cvewatcher/commit/d625e859b6ab5cf87798d901e68c871d85461559"
        },
        "date": 1785929820055,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 114766.34204701554,
            "unit": "iter/sec",
            "range": "stddev: 8.594285327810509e-7",
            "extra": "mean: 8.713356042927087 usec\nrounds: 22663"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 63705.69969422248,
            "unit": "iter/sec",
            "range": "stddev: 0.000024180153258901408",
            "extra": "mean: 15.697182588054847 usec\nrounds: 18539"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 23551.440756996442,
            "unit": "iter/sec",
            "range": "stddev: 0.000004621544906543592",
            "extra": "mean: 42.46024735038468 usec\nrounds: 13398"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "e2010c2c96332ac0096f97c903234a2d71de70d6",
          "message": "feat(dashboard): redesign as a static single-page UI\n\nReplace the inline HTML dashboard with a static single-page app under app/static (sidebar with Overview / Assets / Findings, dark & light themes, user menu). Mount StaticFiles and serve it at /dashboard.\n\nOverview shows the security posture; Assets offers full CRUD with an ecosystem field; Findings is a global table with inline triage, severity/KEV/EPSS badges, filtering and CSV/JSON export.",
          "timestamp": "2026-08-05T14:31:59+02:00",
          "tree_id": "e3fe02e71baf885d8200e10604360ddadb7acccb",
          "url": "https://github.com/mangrisano/cvewatcher/commit/e2010c2c96332ac0096f97c903234a2d71de70d6"
        },
        "date": 1785933154539,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 82915.36205800054,
            "unit": "iter/sec",
            "range": "stddev: 0.0000011772562601219857",
            "extra": "mean: 12.060491266992058 usec\nrounds: 19352"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 47751.821765489025,
            "unit": "iter/sec",
            "range": "stddev: 0.000031919836174715633",
            "extra": "mean: 20.94160940939672 usec\nrounds: 12243"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18300.020091125218,
            "unit": "iter/sec",
            "range": "stddev: 0.000003915219965765256",
            "extra": "mean: 54.64474875002789 usec\nrounds: 11801"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "54d0ae34a47317f9f02d932f161d7e03aa116dd6",
          "message": "chore(release): 2.2.0",
          "timestamp": "2026-08-05T15:16:25+02:00",
          "tree_id": "1816f29a99e6ebd00b780319a4fdb8bb39cb5365",
          "url": "https://github.com/mangrisano/cvewatcher/commit/54d0ae34a47317f9f02d932f161d7e03aa116dd6"
        },
        "date": 1785935819589,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 114317.48811852267,
            "unit": "iter/sec",
            "range": "stddev: 9.660634243688852e-7",
            "extra": "mean: 8.747567992074973 usec\nrounds: 21076"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 65184.04022894923,
            "unit": "iter/sec",
            "range": "stddev: 0.000026324625029005495",
            "extra": "mean: 15.34117855364057 usec\nrounds: 17961"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 25539.927819202097,
            "unit": "iter/sec",
            "range": "stddev: 0.000002469120576910685",
            "extra": "mean: 39.154378472759575 usec\nrounds: 12310"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "19d3546f50cc13e245822aec15897c566d545324",
          "message": "chore(release): 2.3.0\n\nCo-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>",
          "timestamp": "2026-08-05T16:07:33+02:00",
          "tree_id": "48acac3dc71420d75373e4980c5511bcbdf4797f",
          "url": "https://github.com/mangrisano/cvewatcher/commit/19d3546f50cc13e245822aec15897c566d545324"
        },
        "date": 1785938900024,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 79729.25052279621,
            "unit": "iter/sec",
            "range": "stddev: 0.0000019006551168621028",
            "extra": "mean: 12.542448266387249 usec\nrounds: 21775"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 47407.68347592422,
            "unit": "iter/sec",
            "range": "stddev: 0.000025695812945643894",
            "extra": "mean: 21.093627165053224 usec\nrounds: 15704"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18179.86350758681,
            "unit": "iter/sec",
            "range": "stddev: 0.0000039831260159587355",
            "extra": "mean: 55.005913525295746 usec\nrounds: 11460"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "6762cddb9e64dcdafb64c6dad72f738c3e2272da",
          "message": "docs(readme): document registration gating, rate limiting, and session refresh\n\nThe 2.3.0 auth changes (closed-by-default sign-up, per-IP rate limits on\nlogin/register, silent session refresh) weren't reflected in the README.\n\nCo-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>",
          "timestamp": "2026-08-05T16:10:58+02:00",
          "tree_id": "73c39d77fb80ca96017712fdce1319f898fe85c4",
          "url": "https://github.com/mangrisano/cvewatcher/commit/6762cddb9e64dcdafb64c6dad72f738c3e2272da"
        },
        "date": 1785939093437,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 93656.81008343968,
            "unit": "iter/sec",
            "range": "stddev: 0.0000010307628126545692",
            "extra": "mean: 10.677280158368529 usec\nrounds: 19696"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 54178.91336533112,
            "unit": "iter/sec",
            "range": "stddev: 0.000029484524895553188",
            "extra": "mean: 18.457365382301965 usec\nrounds: 16662"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 20903.361733836526,
            "unit": "iter/sec",
            "range": "stddev: 0.000004421936670823901",
            "extra": "mean: 47.8391950889549 usec\nrounds: 10344"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "36750864cbb2a8166c29ffb1cee0cd910273fc6f",
          "message": "fix(db): run Alembic migrations automatically on startup against Postgres\n\ncreate_tables() only ever ran Base.metadata.create_all(), which creates\nmissing tables but never alters existing ones, and the Dockerfile's\n`alembic upgrade head` was commented out. An existing production deployment\nupgrading past a schema-changing release (e.g. the ecosystem column) would\nstart fine but 500 on first use of the new column until someone manually ran\nthe migration. app.database.init_schema() now runs `alembic upgrade head`\nfor Postgres on every startup; SQLite (dev/test) keeps create_all(), since\nthe migrations use Postgres-specific types.\n\nCo-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>",
          "timestamp": "2026-08-05T16:32:52+02:00",
          "tree_id": "4ccacd1a1e2db486178f818525cb4ea1b850a510",
          "url": "https://github.com/mangrisano/cvewatcher/commit/36750864cbb2a8166c29ffb1cee0cd910273fc6f"
        },
        "date": 1785940409667,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 88808.7217481529,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012322561463471594",
            "extra": "mean: 11.260155312626136 usec\nrounds: 19773"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 47865.12994463389,
            "unit": "iter/sec",
            "range": "stddev: 0.000028385908002849924",
            "extra": "mean: 20.89203562503039 usec\nrounds: 14428"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18941.99273985103,
            "unit": "iter/sec",
            "range": "stddev: 0.0000028804573775591096",
            "extra": "mean: 52.79275595413751 usec\nrounds: 11715"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "a0781a99631212619fd80b25f1dda4367bc03a54",
          "message": "chore(release): 2.3.1\n\nCo-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>",
          "timestamp": "2026-08-05T16:33:47+02:00",
          "tree_id": "3ad2fc9e4ddc663bb9dcce2071aac1b6a0cb48e5",
          "url": "https://github.com/mangrisano/cvewatcher/commit/a0781a99631212619fd80b25f1dda4367bc03a54"
        },
        "date": 1785940459041,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 83997.30642768458,
            "unit": "iter/sec",
            "range": "stddev: 0.000001177740714024731",
            "extra": "mean: 11.905143659111562 usec\nrounds: 21732"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 48488.12862727242,
            "unit": "iter/sec",
            "range": "stddev: 0.000028163288352152517",
            "extra": "mean: 20.62360475255678 usec\nrounds: 16286"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18512.955026701133,
            "unit": "iter/sec",
            "range": "stddev: 0.000003334726707053165",
            "extra": "mean: 54.0162280174994 usec\nrounds: 11657"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "d696a0ecd550f669be9d8be75558ea7af512ab0d",
          "message": "fix(db): stop Alembic from disabling app/uvicorn loggers on startup\n\ninit_schema() (added in 2.3.1) runs `alembic upgrade head` in-process on\nevery startup. alembic/env.py calls fileConfig(config.config_file_name) when\na config file is attached to the Config object, and fileConfig() defaults to\ndisable_existing_loggers=True. alembic.ini only declares root/sqlalchemy/\nalembic loggers, so this silently disabled every other logger in the process\nafter the first migration ran — including uvicorn.access, which is why HTTP\naccess logs vanished with no error after startup. Building the Config\nwithout a file (script_location set directly instead) skips fileConfig()\nentirely.\n\nCo-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>",
          "timestamp": "2026-08-05T17:02:22+02:00",
          "tree_id": "0f7abb5bf5798f7caab073136ea07b5dece16662",
          "url": "https://github.com/mangrisano/cvewatcher/commit/d696a0ecd550f669be9d8be75558ea7af512ab0d"
        },
        "date": 1785942187244,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 100539.06741721834,
            "unit": "iter/sec",
            "range": "stddev: 0.0000011878480947950781",
            "extra": "mean: 9.946382293861816 usec\nrounds: 19914"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 56236.278967840684,
            "unit": "iter/sec",
            "range": "stddev: 0.000026989908974389303",
            "extra": "mean: 17.782115359585944 usec\nrounds: 16895"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 22146.464818576413,
            "unit": "iter/sec",
            "range": "stddev: 0.000003252986923778193",
            "extra": "mean: 45.15393351453555 usec\nrounds: 11777"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "6a26748979a5c8fd5420c1a267abbbdb5eb0c61c",
          "message": "build: pin dependencies to compatible-release (~=) version ranges\n\nrequirements.txt and pyproject.toml used open-ended lower bounds\n(e.g. uvicorn[standard]>=0.35.0), so a fresh install/build could silently\npull a much newer major/minor version. That's exactly what happened while\ndebugging the previous fix: the Docker build resolved uvicorn 0.52.1 (17\nminor versions ahead of the locally installed 0.35.0), which behaved\ndifferently enough to cost real time to track down. Pinning to ~= locks\neach dependency to its current major.minor (or major, for two-segment\nversions like packaging/cvss) and only allows patch-level updates, trading\na bit of manual-bump maintenance for reproducible builds.\n\nCo-Authored-By: Claude Sonnet 5 <noreply@anthropic.com>",
          "timestamp": "2026-08-05T17:58:03+02:00",
          "tree_id": "a131def44e515b5f007876cdda63690933915534",
          "url": "https://github.com/mangrisano/cvewatcher/commit/6a26748979a5c8fd5420c1a267abbbdb5eb0c61c"
        },
        "date": 1785945525848,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 112395.17255101097,
            "unit": "iter/sec",
            "range": "stddev: 7.663258679204344e-7",
            "extra": "mean: 8.897179276504481 usec\nrounds: 23249"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 62418.34222629107,
            "unit": "iter/sec",
            "range": "stddev: 0.00002090449880460333",
            "extra": "mean: 16.02093173789535 usec\nrounds: 19513"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 23738.429311659926,
            "unit": "iter/sec",
            "range": "stddev: 0.0000020710389885272557",
            "extra": "mean: 42.12578628817773 usec\nrounds: 14688"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "24c2c0e968405cd549f3bba3010fe86552f742a5",
          "message": "feat(landing): add GitHub Sponsors section",
          "timestamp": "2026-08-06T09:58:00+02:00",
          "tree_id": "483a4acbc09317d9d1c6f2e02ea51f2bc44d6ea4",
          "url": "https://github.com/mangrisano/cvewatcher/commit/24c2c0e968405cd549f3bba3010fe86552f742a5"
        },
        "date": 1786003809282,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 79488.78320896126,
            "unit": "iter/sec",
            "range": "stddev: 0.0000025615649593273556",
            "extra": "mean: 12.580391341142883 usec\nrounds: 21273"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 47187.60663941267,
            "unit": "iter/sec",
            "range": "stddev: 0.000023084593460344924",
            "extra": "mean: 21.192005088148857 usec\nrounds: 16509"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 17625.72419221554,
            "unit": "iter/sec",
            "range": "stddev: 0.000004043370411464627",
            "extra": "mean: 56.73525746202549 usec\nrounds: 10654"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "d1d090e59f12deff88595aa8731e07c077a81904",
          "message": "fix(assets): drop untriaged findings when an asset's identity changes\n\nChanging name, version, CPE or ecosystem left the old version's findings\nlinked, so digests and metrics kept reporting CVEs that no longer apply.\nOpen findings are now dropped on such a change and the next monitoring cycle\nre-links the ones that still apply; triaged findings keep status and notes.",
          "timestamp": "2026-09-29T19:43:15+02:00",
          "tree_id": "515d4f285d9c6c78fa6146c0ac2ae42523db79a3",
          "url": "https://github.com/mangrisano/cvewatcher/commit/d1d090e59f12deff88595aa8731e07c077a81904"
        },
        "date": 1790703822570,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 116890.61805041207,
            "unit": "iter/sec",
            "range": "stddev: 8.878096545624841e-7",
            "extra": "mean: 8.555006523865964 usec\nrounds: 39547"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 68374.36265954853,
            "unit": "iter/sec",
            "range": "stddev: 0.00000226972655635135",
            "extra": "mean: 14.625364845873987 usec\nrounds: 20595"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 26226.793652123284,
            "unit": "iter/sec",
            "range": "stddev: 0.000002098991324593799",
            "extra": "mean: 38.128946041371755 usec\nrounds: 15864"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "b309e76f38c10aa7c418e47542fc4622f606690b",
          "message": "fix(auth): fail closed on Redis outages and prune the DB blocklist\n\nWith REDIS_URL set, a worker that could not ping Redis at startup fell\nback to the database blocklist for its whole lifetime and never saw\nrevocations stored in Redis, accepting revoked tokens. Redis is now the only\nbackend when configured; errors raise BlocklistUnavailableError, served as\n503, and the client reconnects on its own.\n\nThe database backend never pruned expired rows (purge_expired_tokens had no\ncaller) and a duplicate revoke raced into an IntegrityError. Expired rows\nare now deleted on every revocation and the duplicate is ignored.",
          "timestamp": "2026-09-29T20:24:15+02:00",
          "tree_id": "a8cae0662d21caad81fa8ac233c3eaa4eb172c56",
          "url": "https://github.com/mangrisano/cvewatcher/commit/b309e76f38c10aa7c418e47542fc4622f606690b"
        },
        "date": 1790706383926,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 117705.38787521642,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012779261505196162",
            "extra": "mean: 8.495787814404341 usec\nrounds: 26835"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 66033.92554083036,
            "unit": "iter/sec",
            "range": "stddev: 0.000018464280842036372",
            "extra": "mean: 15.14373092027788 usec\nrounds: 21135"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 25937.798245266633,
            "unit": "iter/sec",
            "range": "stddev: 0.000003943579308562594",
            "extra": "mean: 38.55377355256008 usec\nrounds: 15752"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "043a910d5f2f078bbc03f997aca14043e123ce3e",
          "message": "chore(release): 2.4.0",
          "timestamp": "2026-09-29T20:27:59+02:00",
          "tree_id": "01ff65d7f4204bc5004091767873e5a580959ab1",
          "url": "https://github.com/mangrisano/cvewatcher/commit/043a910d5f2f078bbc03f997aca14043e123ce3e"
        },
        "date": 1790706505858,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 157321.13899266874,
            "unit": "iter/sec",
            "range": "stddev: 6.804340519658487e-7",
            "extra": "mean: 6.356424867014219 usec\nrounds: 47935"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 86097.262452076,
            "unit": "iter/sec",
            "range": "stddev: 0.00002040329462129359",
            "extra": "mean: 11.614771149740404 usec\nrounds: 21726"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 34298.64582620766,
            "unit": "iter/sec",
            "range": "stddev: 0.000002720150486860628",
            "extra": "mean: 29.155670024613567 usec\nrounds: 18265"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "8b9378636bdd58105b47629f1f64abbe5f1aa3f7",
          "message": "refactor(config): read all settings from one typed Settings object\n\nAbout 40 os.getenv calls were spread over 13 modules, each with its own\ndefault and parsing (three copies of _is_truthy, ad-hoc int() casts).\napp/config.py now declares every setting once with pydantic-settings and\nget_settings() (cached) is the only way modules read configuration.\n\nMalformed values (e.g. MONITOR_ENABLED=maybe, NVD_MAX_CONCURRENCY=0) now\nstop startup with a validation error instead of silently becoming false or\nbeing ignored; empty variables still fall back to the default. Adds\npydantic-settings to the dependencies.",
          "timestamp": "2026-09-29T21:05:18+02:00",
          "tree_id": "147316ed4c1c958b6622d749942300b852f8f098",
          "url": "https://github.com/mangrisano/cvewatcher/commit/8b9378636bdd58105b47629f1f64abbe5f1aa3f7"
        },
        "date": 1790713088897,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 86310.7712411622,
            "unit": "iter/sec",
            "range": "stddev: 0.0000013187552378831",
            "extra": "mean: 11.586039443511464 usec\nrounds: 37953"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 48875.21435892676,
            "unit": "iter/sec",
            "range": "stddev: 0.00000271152775650136",
            "extra": "mean: 20.460268320385506 usec\nrounds: 17576"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18663.753468134375,
            "unit": "iter/sec",
            "range": "stddev: 0.0000033907037919745553",
            "extra": "mean: 53.57979045894243 usec\nrounds: 11592"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "f2d8476176b2f4981b55efe64113acf13755ed82",
          "message": "fix(types): accept ORM asset ids in FindingRepository\n\nCI's pyright step failed after the repository refactor: the 1.x-style\nmodels type Asset.id as a Column, which is not assignable to the UUID the\nrepository methods declared. The asset id is now typed UUID | Column.",
          "timestamp": "2026-09-29T22:23:42+02:00",
          "tree_id": "f3282e50461b4adc05bf39009d24e09c38ce626a",
          "url": "https://github.com/mangrisano/cvewatcher/commit/f2d8476176b2f4981b55efe64113acf13755ed82"
        },
        "date": 1790713528365,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 87819.26426100874,
            "unit": "iter/sec",
            "range": "stddev: 0.000001454511663501447",
            "extra": "mean: 11.387023205157895 usec\nrounds: 26632"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 48261.319629181664,
            "unit": "iter/sec",
            "range": "stddev: 0.000002689834234293042",
            "extra": "mean: 20.720527488339556 usec\nrounds: 17371"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18553.275965968038,
            "unit": "iter/sec",
            "range": "stddev: 0.0000035129586072164817",
            "extra": "mean: 53.89883715599785 usec\nrounds: 11772"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "b4392efd2c5160e398d6361d1fcb01cf1bd56627",
          "message": "chore(release): 2.5.0",
          "timestamp": "2026-09-29T22:27:44+02:00",
          "tree_id": "8d3a878a8daf3fa311672ad1d7d8ba32a5973ad3",
          "url": "https://github.com/mangrisano/cvewatcher/commit/b4392efd2c5160e398d6361d1fcb01cf1bd56627"
        },
        "date": 1790713699736,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 93743.33191632682,
            "unit": "iter/sec",
            "range": "stddev: 0.0000011018556076638347",
            "extra": "mean: 10.667425400374904 usec\nrounds: 29913"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 48437.35508666366,
            "unit": "iter/sec",
            "range": "stddev: 0.0000029975600664952835",
            "extra": "mean: 20.645223055858633 usec\nrounds: 15727"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18784.216723322905,
            "unit": "iter/sec",
            "range": "stddev: 0.0000029692006072802142",
            "extra": "mean: 53.23618305353012 usec\nrounds: 12215"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "a74c538f6767ecd64a5a01a807b046bb69c870f9",
          "message": "chore(release): 2.6.0",
          "timestamp": "2026-09-29T22:44:15+02:00",
          "tree_id": "8c64754eb0a358fd26d85680e38fdb1081bd6b38",
          "url": "https://github.com/mangrisano/cvewatcher/commit/a74c538f6767ecd64a5a01a807b046bb69c870f9"
        },
        "date": 1790714681297,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 91765.56070652536,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012837966835887368",
            "extra": "mean: 10.897334384498466 usec\nrounds: 38052"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 49074.456515882644,
            "unit": "iter/sec",
            "range": "stddev: 0.000003295765295626064",
            "extra": "mean: 20.377199687914143 usec\nrounds: 16020"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18516.08263811276,
            "unit": "iter/sec",
            "range": "stddev: 0.0000029978249036434902",
            "extra": "mean: 54.00710396170086 usec\nrounds: 11687"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "9aac2ae85246695fbe1b4d3d64ede4b53f1f4fd1",
          "message": "chore(release): 2.6.1",
          "timestamp": "2026-09-29T23:05:14+02:00",
          "tree_id": "4ad97d01a5388e1ce5a9a5450029307da71416b1",
          "url": "https://github.com/mangrisano/cvewatcher/commit/9aac2ae85246695fbe1b4d3d64ede4b53f1f4fd1"
        },
        "date": 1790715944626,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 93396.08134315201,
            "unit": "iter/sec",
            "range": "stddev: 0.0000013591789630862585",
            "extra": "mean: 10.707087338341761 usec\nrounds: 37120"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 49024.168581080914,
            "unit": "iter/sec",
            "range": "stddev: 0.0000030985471600988975",
            "extra": "mean: 20.398102179868758 usec\nrounds: 16882"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 19062.345751679994,
            "unit": "iter/sec",
            "range": "stddev: 0.0000024687423371401026",
            "extra": "mean: 52.45944088029504 usec\nrounds: 12314"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "17d3d5e980986fec508b437733e33273bebbbeea",
          "message": "chore(release): 2.6.2",
          "timestamp": "2026-09-30T09:55:10+02:00",
          "tree_id": "8229617404e8bc416150cd29e6b605055587c337",
          "url": "https://github.com/mangrisano/cvewatcher/commit/17d3d5e980986fec508b437733e33273bebbbeea"
        },
        "date": 1790754937301,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 119041.2116684767,
            "unit": "iter/sec",
            "range": "stddev: 0.0000010815491957664835",
            "extra": "mean: 8.400452129006766 usec\nrounds: 39126"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 61095.48018397664,
            "unit": "iter/sec",
            "range": "stddev: 0.0000029512458536975803",
            "extra": "mean: 16.367822905863136 usec\nrounds: 20283"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 24286.309404752417,
            "unit": "iter/sec",
            "range": "stddev: 0.00000216606018951641",
            "extra": "mean: 41.17546158760199 usec\nrounds: 15659"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "9d196e0aba4e8377efd7a9aba6612d82d399a48d",
          "message": "chore(release): 2.7.0",
          "timestamp": "2026-09-30T10:43:57+02:00",
          "tree_id": "401ec4ba789476dbaf4bbf0ea673f791c0b21366",
          "url": "https://github.com/mangrisano/cvewatcher/commit/9d196e0aba4e8377efd7a9aba6612d82d399a48d"
        },
        "date": 1790757867299,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 87203.03036029388,
            "unit": "iter/sec",
            "range": "stddev: 0.0000018181102537473904",
            "extra": "mean: 11.4674913918511 usec\nrounds: 39846"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 49133.53542023161,
            "unit": "iter/sec",
            "range": "stddev: 0.000002599420507170946",
            "extra": "mean: 20.35269783554456 usec\nrounds: 19496"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18631.112974693628,
            "unit": "iter/sec",
            "range": "stddev: 0.000003475308994528093",
            "extra": "mean: 53.67365875341348 usec\nrounds: 12258"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "413b80d78ff77a77ce3c3234a24aa271c75d0687",
          "message": "chore(release): 2.7.1",
          "timestamp": "2026-09-30T11:26:33+02:00",
          "tree_id": "92806daf8192cf0d4a773756bfef6735b1c63c47",
          "url": "https://github.com/mangrisano/cvewatcher/commit/413b80d78ff77a77ce3c3234a24aa271c75d0687"
        },
        "date": 1790760423143,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 84155.65222002307,
            "unit": "iter/sec",
            "range": "stddev: 0.0000017669451927847616",
            "extra": "mean: 11.882743150579149 usec\nrounds: 24929"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 47703.510842150885,
            "unit": "iter/sec",
            "range": "stddev: 0.0000026384580086771875",
            "extra": "mean: 20.96281766993969 usec\nrounds: 17227"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18232.911914831286,
            "unit": "iter/sec",
            "range": "stddev: 0.0000036882113093024784",
            "extra": "mean: 54.84587457402047 usec\nrounds: 12031"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "d2efb7dea4931179daba62ecf4ed1340f1447265",
          "message": "chore(release): 2.8.0",
          "timestamp": "2026-09-30T13:08:17+02:00",
          "tree_id": "901c592f3b54da106bda08c0f11907eb5771e0f9",
          "url": "https://github.com/mangrisano/cvewatcher/commit/d2efb7dea4931179daba62ecf4ed1340f1447265"
        },
        "date": 1790766525095,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 90557.44400320767,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012193066863430177",
            "extra": "mean: 11.042714500252222 usec\nrounds: 39282"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 49080.69820937991,
            "unit": "iter/sec",
            "range": "stddev: 0.0000030600437043641815",
            "extra": "mean: 20.374608277452907 usec\nrounds: 17469"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18664.779679805462,
            "unit": "iter/sec",
            "range": "stddev: 0.0000035378667889820155",
            "extra": "mean: 53.57684457866704 usec\nrounds: 11916"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "56a8b058a9fc5078d8272722bc3b196d7ceaab38",
          "message": "chore(release): 2.9.0",
          "timestamp": "2026-09-30T13:48:21+02:00",
          "tree_id": "65724129ab492a3a15d86c22c47c9a4fee468aa5",
          "url": "https://github.com/mangrisano/cvewatcher/commit/56a8b058a9fc5078d8272722bc3b196d7ceaab38"
        },
        "date": 1790768927968,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 178457.52450008804,
            "unit": "iter/sec",
            "range": "stddev: 5.614932189307561e-7",
            "extra": "mean: 5.603574311597641 usec\nrounds: 59015"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 89945.89137770346,
            "unit": "iter/sec",
            "range": "stddev: 0.0000014745117754761493",
            "extra": "mean: 11.117795206462185 usec\nrounds: 32252"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 35822.938518848016,
            "unit": "iter/sec",
            "range": "stddev: 0.0000014205304329332353",
            "extra": "mean: 27.915074568041263 usec\nrounds: 22570"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "e4aa8b173da0ed01ee74602b81e3a54f8d5ac35b",
          "message": "chore(release): 2.9.1",
          "timestamp": "2026-09-30T14:10:33+02:00",
          "tree_id": "8339292a67452a92232d60e8693b1b985f5fec80",
          "url": "https://github.com/mangrisano/cvewatcher/commit/e4aa8b173da0ed01ee74602b81e3a54f8d5ac35b"
        },
        "date": 1790770261662,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 89047.29658957348,
            "unit": "iter/sec",
            "range": "stddev: 0.000001393733721946016",
            "extra": "mean: 11.229987189943392 usec\nrounds: 37314"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 48913.33950228191,
            "unit": "iter/sec",
            "range": "stddev: 0.0000031028975313981987",
            "extra": "mean: 20.444320714461703 usec\nrounds: 17408"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18661.601517057683,
            "unit": "iter/sec",
            "range": "stddev: 0.000004327241438706459",
            "extra": "mean: 53.58596897945482 usec\nrounds: 11573"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "abc42c20c64530e1353b320aa4dc641428c53ac4",
          "message": "chore(release): 2.10.0",
          "timestamp": "2026-09-30T14:58:35+02:00",
          "tree_id": "9a75302468cadf27508f8abc6b8826bc941775d5",
          "url": "https://github.com/mangrisano/cvewatcher/commit/abc42c20c64530e1353b320aa4dc641428c53ac4"
        },
        "date": 1790773145139,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 86797.87152894687,
            "unit": "iter/sec",
            "range": "stddev: 0.000001245511504682936",
            "extra": "mean: 11.52101984052112 usec\nrounds: 37751"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 47416.29839147291,
            "unit": "iter/sec",
            "range": "stddev: 0.0000032513674266714465",
            "extra": "mean: 21.089794731421602 usec\nrounds: 17007"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18737.30769908651,
            "unit": "iter/sec",
            "range": "stddev: 0.000002985259246583244",
            "extra": "mean: 53.369460333340875 usec\nrounds: 11874"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "d5c358054e61a5c1e4c66a10c67d0d3438f8f5e4",
          "message": "chore(release): 2.10.1",
          "timestamp": "2026-09-30T15:15:37+02:00",
          "tree_id": "38bf3f742c406fe86d558286594fbc003549a21a",
          "url": "https://github.com/mangrisano/cvewatcher/commit/d5c358054e61a5c1e4c66a10c67d0d3438f8f5e4"
        },
        "date": 1790774165933,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 87519.7066342074,
            "unit": "iter/sec",
            "range": "stddev: 0.0000013773729983411472",
            "extra": "mean: 11.425998080404288 usec\nrounds: 37508"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 49617.70351838208,
            "unit": "iter/sec",
            "range": "stddev: 0.00000334530801967194",
            "extra": "mean: 20.15409680598228 usec\nrounds: 17251"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18694.31311152462,
            "unit": "iter/sec",
            "range": "stddev: 0.0000034882049716435467",
            "extra": "mean: 53.49220343289974 usec\nrounds: 11827"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "b0e6b56a25adad5c00d56a7491720abe419c5c8b",
          "message": "chore(release): 2.11.0",
          "timestamp": "2026-09-30T17:18:45+02:00",
          "tree_id": "f3aa4e2f7dafedb99a2de2466cd1c2bd7b5442dc",
          "url": "https://github.com/mangrisano/cvewatcher/commit/b0e6b56a25adad5c00d56a7491720abe419c5c8b"
        },
        "date": 1790781561394,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 95744.12241352684,
            "unit": "iter/sec",
            "range": "stddev: 7.874363223410727e-7",
            "extra": "mean: 10.444505362751322 usec\nrounds: 38786"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 53377.131774823436,
            "unit": "iter/sec",
            "range": "stddev: 0.0000029055873185026625",
            "extra": "mean: 18.73461474510463 usec\nrounds: 19125"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 20303.80493707169,
            "unit": "iter/sec",
            "range": "stddev: 0.0000021604886296318167",
            "extra": "mean: 49.25185220697971 usec\nrounds: 13140"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "2a61cf9dbe6589ba1b16266538b5bb96efe7aca2",
          "message": "chore(release): 2.12.0",
          "timestamp": "2026-09-30T18:40:22+02:00",
          "tree_id": "de6281d47318a3eb40a53668c237b1a00a162361",
          "url": "https://github.com/mangrisano/cvewatcher/commit/2a61cf9dbe6589ba1b16266538b5bb96efe7aca2"
        },
        "date": 1790786451570,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 84842.39343491581,
            "unit": "iter/sec",
            "range": "stddev: 0.0000013389820135801181",
            "extra": "mean: 11.786560462454643 usec\nrounds: 38404"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 48758.695889028975,
            "unit": "iter/sec",
            "range": "stddev: 0.0000030681114760681154",
            "extra": "mean: 20.50916214568008 usec\nrounds: 18027"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18675.45301729522,
            "unit": "iter/sec",
            "range": "stddev: 0.000002975364049669182",
            "extra": "mean: 53.54622450517834 usec\nrounds: 11973"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "a4efc92f3b964784f16bff65311aae7084527f3e",
          "message": "chore(release): 2.13.0",
          "timestamp": "2026-09-30T20:26:05+02:00",
          "tree_id": "d1dbd709e3bff8cb58c4e10a6dfe5991f3027f62",
          "url": "https://github.com/mangrisano/cvewatcher/commit/a4efc92f3b964784f16bff65311aae7084527f3e"
        },
        "date": 1790792796668,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 87386.47471263826,
            "unit": "iter/sec",
            "range": "stddev: 0.000001392574094317701",
            "extra": "mean: 11.44341848424943 usec\nrounds: 28197"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 47098.209491418915,
            "unit": "iter/sec",
            "range": "stddev: 0.000002601825058305855",
            "extra": "mean: 21.232229649456112 usec\nrounds: 17174"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18240.821884710705,
            "unit": "iter/sec",
            "range": "stddev: 0.000003657525063251043",
            "extra": "mean: 54.8220911492037 usec\nrounds: 11739"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "a820ac54a33b47369aefd95d07bcd27ae72c1ec3",
          "message": "docs: describe accounts and single sign-on across the README",
          "timestamp": "2026-09-30T20:40:16+02:00",
          "tree_id": "76c01cde8aff4b063c75f2b19e8e914667ac1900",
          "url": "https://github.com/mangrisano/cvewatcher/commit/a820ac54a33b47369aefd95d07bcd27ae72c1ec3"
        },
        "date": 1790793639969,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 149921.54448257596,
            "unit": "iter/sec",
            "range": "stddev: 0.0000010803668448790051",
            "extra": "mean: 6.670155403289759 usec\nrounds: 43770"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 83004.4021434747,
            "unit": "iter/sec",
            "range": "stddev: 0.0000031523238053695598",
            "extra": "mean: 12.047553794453947 usec\nrounds: 19937"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 32302.828818715116,
            "unit": "iter/sec",
            "range": "stddev: 0.000002163091811205021",
            "extra": "mean: 30.9570411189696 usec\nrounds: 17194"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "9bb30e931722849bc307c156eb2fd681e0201976",
          "message": "docs: add a demo GIF to the README",
          "timestamp": "2026-09-30T22:40:28+02:00",
          "tree_id": "6a92d6eb488b46167efb1e9f5cf358c7038c7b52",
          "url": "https://github.com/mangrisano/cvewatcher/commit/9bb30e931722849bc307c156eb2fd681e0201976"
        },
        "date": 1790800859694,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 91087.56993149513,
            "unit": "iter/sec",
            "range": "stddev: 0.000001248607330156851",
            "extra": "mean: 10.978446353899626 usec\nrounds: 39453"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 49813.488181234425,
            "unit": "iter/sec",
            "range": "stddev: 0.000002790872448584821",
            "extra": "mean: 20.074884062761072 usec\nrounds: 18165"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18814.226962618228,
            "unit": "iter/sec",
            "range": "stddev: 0.0000043224858612670805",
            "extra": "mean: 53.15126696339364 usec\nrounds: 11908"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "9f0704d66f652befcfa878989cb50d067b36a307",
          "message": "feat(dashboard): numbered pages in the findings table\n\nPrev/Next only stepped one page at a time. The pager now lists the\nfirst and last page plus two pages around the current one, so any page\nis one click away.",
          "timestamp": "2026-10-02T13:02:04+02:00",
          "tree_id": "da41df27987f949bd4dac655f3204edad31e29fa",
          "url": "https://github.com/mangrisano/cvewatcher/commit/9f0704d66f652befcfa878989cb50d067b36a307"
        },
        "date": 1790939003125,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 91430.9815438754,
            "unit": "iter/sec",
            "range": "stddev: 0.0000013004664955039045",
            "extra": "mean: 10.937211688142334 usec\nrounds: 37286"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 47361.54783324982,
            "unit": "iter/sec",
            "range": "stddev: 0.0000034048791959206234",
            "extra": "mean: 21.114174805282808 usec\nrounds: 16567"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18833.57152074557,
            "unit": "iter/sec",
            "range": "stddev: 0.0000027708558175367382",
            "extra": "mean: 53.09667361278127 usec\nrounds: 12093"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "b5dbfb6361f916fc07e9aba7327f970eeefadd9c",
          "message": "fix(scan): survive an asset deleted while it is being scanned\n\nStoring the findings of an asset deleted mid-scan hit a foreign key error outside the save guard, which aborted the whole scan: Rescan answered 500 and the other assets' results were lost (the scheduled scan failed the same way).\n\nEach asset's results are now stored in one guarded step. A deleted asset is reported as \"deleted\" and skipped, without alerts; any other storage failure stays an error for that asset only. Asset fields are read before any write, since a commit or rollback expires them.",
          "timestamp": "2026-10-02T13:27:59+02:00",
          "tree_id": "a53f66c5076119cb0248ec0cad8f6f9e678678ce",
          "url": "https://github.com/mangrisano/cvewatcher/commit/b5dbfb6361f916fc07e9aba7327f970eeefadd9c"
        },
        "date": 1790940554441,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 93621.493823732,
            "unit": "iter/sec",
            "range": "stddev: 8.126277627064592e-7",
            "extra": "mean: 10.681307883024946 usec\nrounds: 41035"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 53980.5836234336,
            "unit": "iter/sec",
            "range": "stddev: 0.0000027793733838466778",
            "extra": "mean: 18.525179478902267 usec\nrounds: 19395"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 20533.01182073873,
            "unit": "iter/sec",
            "range": "stddev: 0.000002317800097426597",
            "extra": "mean: 48.70206128211454 usec\nrounds: 13446"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "deb4a1aec23a5930fbdc4aa0a9f75f1810e39f97",
          "message": "fix(dashboard): move to the last page when the findings shrink below it\n\nViewing page 4 of 200 findings, a scan that left 60 made the table ask for rows past the end and say \"No vulnerabilities match\", although two pages of results existed. The table now moves to the last page that exists, or back to the start when nothing matches. app.js cache-busting version bumped.",
          "timestamp": "2026-10-02T13:33:49+02:00",
          "tree_id": "ecd4ae1ea9f2c40f7ef9df66593f01146d4172ec",
          "url": "https://github.com/mangrisano/cvewatcher/commit/deb4a1aec23a5930fbdc4aa0a9f75f1810e39f97"
        },
        "date": 1790940852324,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 119374.48480790938,
            "unit": "iter/sec",
            "range": "stddev: 9.003668793062382e-7",
            "extra": "mean: 8.376999503781256 usec\nrounds: 50378"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 58185.14396333141,
            "unit": "iter/sec",
            "range": "stddev: 0.0000027918251617782884",
            "extra": "mean: 17.186517586520115 usec\nrounds: 19475"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 22922.043718295874,
            "unit": "iter/sec",
            "range": "stddev: 0.000003525737556599681",
            "extra": "mean: 43.626127420820765 usec\nrounds: 14817"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "9b832827fc3e54f3d85325b4ddd39198dbd146b0",
          "message": "fix(assets): reject malformed asset versions\n\nDebian's version rules accept \"6.12..110-1\" and rank it above every 6.12.x, so OSV.dev treated the typo as an up-to-date kernel and returned only the never-fixed CVEs (815 instead of 2129), with no error anywhere.\n\nAsset versions with repeated or adjacent separators (.., .-, -., --), a leading or trailing '.' or '-', or spaces are now rejected with 422 on create and edit. Real forms such as 6.11~rc4-1~exp1, 2.4.0+~cs1.2.3-1, 1:2.3-1, v1.8.0 and 1.0.0-rc.1+build.5 stay valid.",
          "timestamp": "2026-10-02T13:50:28+02:00",
          "tree_id": "712d5d1d2904eaf809584c91f697d2cb90a50d53",
          "url": "https://github.com/mangrisano/cvewatcher/commit/9b832827fc3e54f3d85325b4ddd39198dbd146b0"
        },
        "date": 1790941854602,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 82992.94473980363,
            "unit": "iter/sec",
            "range": "stddev: 0.000003387823629793744",
            "extra": "mean: 12.049216992301725 usec\nrounds: 26918"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 48514.985209559345,
            "unit": "iter/sec",
            "range": "stddev: 0.0000023988944830469947",
            "extra": "mean: 20.612188083342154 usec\nrounds: 19821"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18426.500923468542,
            "unit": "iter/sec",
            "range": "stddev: 0.0000032509092545287417",
            "extra": "mean: 54.269663250409636 usec\nrounds: 12392"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "3bd03d943e816e5fb4c6649e1e2c37cdf2331ad4",
          "message": "chore(release): 2.14.0",
          "timestamp": "2026-10-02T13:53:15+02:00",
          "tree_id": "c756b2b0c79a335306b5d8f7eaa4ac0996890ea0",
          "url": "https://github.com/mangrisano/cvewatcher/commit/3bd03d943e816e5fb4c6649e1e2c37cdf2331ad4"
        },
        "date": 1790942023537,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 95780.50291463349,
            "unit": "iter/sec",
            "range": "stddev: 9.113270363288968e-7",
            "extra": "mean: 10.440538205267856 usec\nrounds: 40531"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 53325.369123060635,
            "unit": "iter/sec",
            "range": "stddev: 0.0000030258722845016234",
            "extra": "mean: 18.752800335845187 usec\nrounds: 17870"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 20774.841349768907,
            "unit": "iter/sec",
            "range": "stddev: 0.0000020044793519551954",
            "extra": "mean: 48.13514496519242 usec\nrounds: 11927"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "eaf1afac30ec1c5eda7306a03984182180a23576",
          "message": "chore(release): 2.14.1",
          "timestamp": "2026-10-02T14:05:01+02:00",
          "tree_id": "7043ceb721573ac987d8ae02e6220bd005f52805",
          "url": "https://github.com/mangrisano/cvewatcher/commit/eaf1afac30ec1c5eda7306a03984182180a23576"
        },
        "date": 1790942734352,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 84798.55912163202,
            "unit": "iter/sec",
            "range": "stddev: 0.0000016242352684096527",
            "extra": "mean: 11.792653204939908 usec\nrounds: 35508"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 48497.252099783866,
            "unit": "iter/sec",
            "range": "stddev: 0.000003111377157508569",
            "extra": "mean: 20.61972496797312 usec\nrounds: 17198"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 18216.919787269908,
            "unit": "iter/sec",
            "range": "stddev: 0.000008030331635617064",
            "extra": "mean: 54.89402224292638 usec\nrounds: 11824"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "ded34faf1ec98bc3342492e987dca2d97eed50c8",
          "message": "build: make dev also starts the mail worker\n\nWithout it, the confirmation email of a sign-up made on a dev server\nstayed pending in the outbox. The worker runs in the background and a\ntrap stops it when the server exits, Ctrl-C included.\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>",
          "timestamp": "2026-12-21T11:36:14+01:00",
          "tree_id": "8d9124c4f57c0cfe698028811354f5a8b5a313fa",
          "url": "https://github.com/mangrisano/cvewatcher/commit/ded34faf1ec98bc3342492e987dca2d97eed50c8"
        },
        "date": 1797849490328,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 140131.88512871336,
            "unit": "iter/sec",
            "range": "stddev: 0.0000010890856380643155",
            "extra": "mean: 7.136134642601034 usec\nrounds: 35999"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 93152.51448434734,
            "unit": "iter/sec",
            "range": "stddev: 0.000013641786939072571",
            "extra": "mean: 10.735083272153997 usec\nrounds: 24486"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 33907.396643044245,
            "unit": "iter/sec",
            "range": "stddev: 0.000002147853950584443",
            "extra": "mean: 29.492090192808703 usec\nrounds: 19292"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": false,
          "id": "63e3ed3577e3d2cf8b673b00d0a08fd989630a18",
          "message": "feat(ui): the sidebar follows the light and dark themes\n\nThe sidebar used fixed dark \"chrome\" colours in both themes. It now reads\n--nav-* roles from each theme: unchanged in the dark one, white in the\nlight one, where the logo and the active item use darker cyans (5.4:1 and\n6.3:1). The active item gets a bar on its left edge, since its tint alone\nis close to the hover grey. Tooltips keep the dark chrome; the chrome\nvariables only the sidebar used are gone.\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>",
          "timestamp": "2026-12-21T12:13:29+01:00",
          "tree_id": "7fe7f5ad19554fefea57dae25b4f2831e1d9c60e",
          "url": "https://github.com/mangrisano/cvewatcher/commit/63e3ed3577e3d2cf8b673b00d0a08fd989630a18"
        },
        "date": 1797853793447,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 87942.25825827746,
            "unit": "iter/sec",
            "range": "stddev: 0.0000011522273465557534",
            "extra": "mean: 11.3710975793128 usec\nrounds: 30693"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 62061.22446480672,
            "unit": "iter/sec",
            "range": "stddev: 0.000014338368855538971",
            "extra": "mean: 16.11312069047354 usec\nrounds: 19637"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 22281.214812829065,
            "unit": "iter/sec",
            "range": "stddev: 0.0000029474051347915075",
            "extra": "mean: 44.88085629084374 usec\nrounds: 14084"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "c89e09b6107e37f21a6c8967e4c4655079314ed0",
          "message": "feat: findings are resolved, not deleted\n\nA complete scan used to delete the untriaged findings it no longer saw\nand hide the triaged ones. Both now get resolved_at, kept with their\nstatus, so how long a finding was exposed (first_seen to resolved_at) can\nbe measured. A finding that comes back is reopened with its first\nfirst_seen; an untriaged one is alerted as new again, as when it was\ndeleted. A change of the asset's identity resolves its untriaged findings\ninstead of deleting them.\n\nThe visible-link condition also requires resolved_at IS NULL, so lists,\ncounts, digests and metrics are unchanged. GET /cves/recent leaves out\nCVEs whose findings are all resolved, through the ORM instead of raw SQL.\nMigration inventory 0002 adds the column and resolves the findings that\nwere already hidden, at their asset's last complete scan.",
          "timestamp": "2026-12-21T16:38:24+01:00",
          "tree_id": "7b1c71c563b7b0b4f95753b7b09a90c042c3593c",
          "url": "https://github.com/mangrisano/cvewatcher/commit/c89e09b6107e37f21a6c8967e4c4655079314ed0"
        },
        "date": 1797868207000,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 133047.24874506626,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012913118710821535",
            "extra": "mean: 7.516126860436733 usec\nrounds: 39910"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 87518.93925980358,
            "unit": "iter/sec",
            "range": "stddev: 0.000010667375547455653",
            "extra": "mean: 11.426098264644853 usec\nrounds: 23050"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 31654.28633462477,
            "unit": "iter/sec",
            "range": "stddev: 0.000002387837356941485",
            "extra": "mean: 31.591298234582485 usec\nrounds: 19089"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "4a62ebce5364a99a03e8155bbad167680528d5db",
          "message": "refactor: findings list through the ORM with stored sort keys",
          "timestamp": "2026-12-21T17:08:57+01:00",
          "tree_id": "600bfe8d8a89293f4c8db2d26e7fe3c31539372c",
          "url": "https://github.com/mangrisano/cvewatcher/commit/4a62ebce5364a99a03e8155bbad167680528d5db"
        },
        "date": 1797869423436,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 182674.948862753,
            "unit": "iter/sec",
            "range": "stddev: 9.292715290678102e-7",
            "extra": "mean: 5.474204351639471 usec\nrounds: 61448"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 117018.25818202512,
            "unit": "iter/sec",
            "range": "stddev: 0.0000109292000204128",
            "extra": "mean: 8.54567497017835 usec\nrounds: 25170"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 41283.28746247729,
            "unit": "iter/sec",
            "range": "stddev: 0.000010533031264975505",
            "extra": "mean: 24.222877136635688 usec\nrounds: 21178"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "0d193380916bf7af1f62cc4f18af724b05b1a890",
          "message": "fix: change every colour at once when switching theme",
          "timestamp": "2026-12-22T12:00:38+01:00",
          "tree_id": "07b9ff0bd2fc74dcc69944ec1267239156dc5f10",
          "url": "https://github.com/mangrisano/cvewatcher/commit/0d193380916bf7af1f62cc4f18af724b05b1a890"
        },
        "date": 1797937259857,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 122090.0430277546,
            "unit": "iter/sec",
            "range": "stddev: 8.597029400687326e-7",
            "extra": "mean: 8.19067612067817 usec\nrounds: 41605"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 88081.30204423337,
            "unit": "iter/sec",
            "range": "stddev: 0.000011096940762570184",
            "extra": "mean: 11.353147339917978 usec\nrounds: 22913"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 31153.411741920016,
            "unit": "iter/sec",
            "range": "stddev: 0.000006032235805471795",
            "extra": "mean: 32.099213026302365 usec\nrounds: 17979"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "8bf21d4bec0a949c926574653392c06efaa40f96",
          "message": "feat: audit log, with each finding's history in its panel",
          "timestamp": "2026-12-22T12:24:57+01:00",
          "tree_id": "8f554df4fe7bf54037b78da05ebcc9ca74ace8c2",
          "url": "https://github.com/mangrisano/cvewatcher/commit/8bf21d4bec0a949c926574653392c06efaa40f96"
        },
        "date": 1797939307084,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 87532.89820985368,
            "unit": "iter/sec",
            "range": "stddev: 0.0000011037796278178895",
            "extra": "mean: 11.42427613447202 usec\nrounds: 41143"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 63339.48976106131,
            "unit": "iter/sec",
            "range": "stddev: 0.000016251460969007632",
            "extra": "mean: 15.787938989915288 usec\nrounds: 20177"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 22666.814345561696,
            "unit": "iter/sec",
            "range": "stddev: 0.000004340802717261622",
            "extra": "mean: 44.117359623400546 usec\nrounds: 14657"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "23e9355ce539480f9144df1ce4dcb07ddb359025",
          "message": "feat: the versions that fix each vulnerability",
          "timestamp": "2026-12-22T12:43:52+01:00",
          "tree_id": "ffde2201632f5b2e5ea39163a5caa4c202dad443",
          "url": "https://github.com/mangrisano/cvewatcher/commit/23e9355ce539480f9144df1ce4dcb07ddb359025"
        },
        "date": 1797939851443,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 179851.14654830899,
            "unit": "iter/sec",
            "range": "stddev: 7.286728782482687e-7",
            "extra": "mean: 5.560153600307433 usec\nrounds: 57884"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 117498.59872329226,
            "unit": "iter/sec",
            "range": "stddev: 0.000010903409660034094",
            "extra": "mean: 8.510739794905874 usec\nrounds: 25453"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 44678.70710838295,
            "unit": "iter/sec",
            "range": "stddev: 0.0000013924989984266265",
            "extra": "mean: 22.3820263548399 usec\nrounds: 21552"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "c5df7131649c9f9e0b5750ac019de18b1c30600f",
          "message": "feat: show password button on every password field",
          "timestamp": "2026-12-22T12:47:10+01:00",
          "tree_id": "eaa7f2841419c27256478fac0d6390bcbc6475fd",
          "url": "https://github.com/mangrisano/cvewatcher/commit/c5df7131649c9f9e0b5750ac019de18b1c30600f"
        },
        "date": 1797940049668,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 181614.65117068373,
            "unit": "iter/sec",
            "range": "stddev: 6.955089028900872e-7",
            "extra": "mean: 5.506163701849073 usec\nrounds: 45534"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 117769.36194889061,
            "unit": "iter/sec",
            "range": "stddev: 0.000011214535273605997",
            "extra": "mean: 8.491172775768105 usec\nrounds: 23435"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 43310.83969654816,
            "unit": "iter/sec",
            "range": "stddev: 0.0000020356801101986935",
            "extra": "mean: 23.088908158012444 usec\nrounds: 21341"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "28eca42024c1f54c20faf47e2bda6cf2c64aae60",
          "message": "feat: database health check, HSTS, signed images and security policy\n\n- GET /health answers 503 when the database fails or does not answer\n  within 3 seconds\n- HSTS for a year when PUBLIC_URL is https, through Hinoki's settings\n- the release workflow signs the images with cosign and attaches their\n  SBOM and provenance; CI and release run with read-only permissions\n- SECURITY.md and weekly Dependabot updates",
          "timestamp": "2026-12-22T13:00:51+01:00",
          "tree_id": "e12e277e4f13601fb290946be69c9f01fe9ba039",
          "url": "https://github.com/mangrisano/cvewatcher/commit/28eca42024c1f54c20faf47e2bda6cf2c64aae60"
        },
        "date": 1797940869592,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 190943.1865977981,
            "unit": "iter/sec",
            "range": "stddev: 6.07944963158961e-7",
            "extra": "mean: 5.237159899852282 usec\nrounds: 42364"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 123062.75208497132,
            "unit": "iter/sec",
            "range": "stddev: 0.000015642235337463",
            "extra": "mean: 8.125935614616585 usec\nrounds: 23934"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 45577.11955609731,
            "unit": "iter/sec",
            "range": "stddev: 0.0000014745743621275805",
            "extra": "mean: 21.940833684524062 usec\nrounds: 21826"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "f030d9842e44c42e503adef60231ed8a74664fec",
          "message": "build: update dependencies, GitHub Actions and Keycloak\n\n- hinoki-api 0.1.0rc2, cryptography 51.0.1, packaging 26.4,\n  pytest 9.2.0, ruff 0.17.8\n- current majors of the checkout, setup-uv and Docker actions\n- Keycloak 26.8 for local single sign-on",
          "timestamp": "2026-12-22T13:23:57+01:00",
          "tree_id": "287b78399db59384e6666bb6e173db08e1239b9b",
          "url": "https://github.com/mangrisano/cvewatcher/commit/f030d9842e44c42e503adef60231ed8a74664fec"
        },
        "date": 1797942260357,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 124619.7792058135,
            "unit": "iter/sec",
            "range": "stddev: 9.035901455069088e-7",
            "extra": "mean: 8.024408375402981 usec\nrounds: 36846"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 90377.2010366374,
            "unit": "iter/sec",
            "range": "stddev: 0.0000033106515368628135",
            "extra": "mean: 11.06473743964052 usec\nrounds: 23606"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 32731.521942735922,
            "unit": "iter/sec",
            "range": "stddev: 0.0000018223094740515586",
            "extra": "mean: 30.55158882466598 usec\nrounds: 18165"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "3e7187bf509c55876c0a1eea80724c712000b94e",
          "message": "feat: activity page, the audit log in the dashboard\n\n- a table of events filtered by type and date, with the filters in the\n  URL; admins see every account and can filter by one\n- GET /audit takes a category; GET /user says whether the account is an\n  admin",
          "timestamp": "2026-12-22T13:43:07+01:00",
          "tree_id": "b537b7e2ddd10e5678b3bd107215260b6cb43ef3",
          "url": "https://github.com/mangrisano/cvewatcher/commit/3e7187bf509c55876c0a1eea80724c712000b94e"
        },
        "date": 1797943405311,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 183361.41484820828,
            "unit": "iter/sec",
            "range": "stddev: 8.802349268401718e-7",
            "extra": "mean: 5.453710099411198 usec\nrounds: 44260"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 125978.77888880104,
            "unit": "iter/sec",
            "range": "stddev: 0.0000031624639357595064",
            "extra": "mean: 7.937844840381253 usec\nrounds: 20205"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 47282.40281899177,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012600783827552279",
            "extra": "mean: 21.14951737601485 usec\nrounds: 24833"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "de72b7f32eae2bf29fe0d3769b2589c2b2563041",
          "message": "feat: history by day in place of the activity page\n\n- the history opens from the overview: a few lines per day, filtered by\n  kind, and a line that counts several events opens to list them\n- recent sign-ins, failed attempts and password changes in the user menu\n- GET /changes takes kind and before; GET /user no longer returns admin",
          "timestamp": "2026-12-22T14:07:05+01:00",
          "tree_id": "aa18d3a81598cfff092861b5de036bd298ca508c",
          "url": "https://github.com/mangrisano/cvewatcher/commit/de72b7f32eae2bf29fe0d3769b2589c2b2563041"
        },
        "date": 1797944845823,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 183590.31474996475,
            "unit": "iter/sec",
            "range": "stddev: 0.000001340576309659414",
            "extra": "mean: 5.446910428591615 usec\nrounds: 44378"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 120609.21912407315,
            "unit": "iter/sec",
            "range": "stddev: 0.000001906762999416214",
            "extra": "mean: 8.291240149488736 usec\nrounds: 36927"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 45051.039302618396,
            "unit": "iter/sec",
            "range": "stddev: 0.0000013929296869842615",
            "extra": "mean: 22.197046183169395 usec\nrounds: 25702"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "4bada978e71b7ec7f6110c51b38e4b4237d47dd0",
          "message": "feat: API tokens for scripts and CI\n\n- created and revoked in the user menu, read-only or read and write,\n  valid for up to a year; only their hash is stored\n- accepted on assets, findings, CVEs and the history, never on the\n  account, and without admin rights\n- a password reset revokes them\n- migration accounts 0003 adds the table",
          "timestamp": "2026-12-22T15:34:20+01:00",
          "tree_id": "1c7ca178b01b325d018266ab1bcba1aadd03ae3b",
          "url": "https://github.com/mangrisano/cvewatcher/commit/4bada978e71b7ec7f6110c51b38e4b4237d47dd0"
        },
        "date": 1797950081257,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 90540.35674175572,
            "unit": "iter/sec",
            "range": "stddev: 0.0000017805075366240047",
            "extra": "mean: 11.04479854052548 usec\nrounds: 28641"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 64171.54433358311,
            "unit": "iter/sec",
            "range": "stddev: 0.0000037244657437303953",
            "extra": "mean: 15.583231015942165 usec\nrounds: 20886"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 22977.17862970211,
            "unit": "iter/sec",
            "range": "stddev: 0.0000028538420826932974",
            "extra": "mean: 43.52144430418978 usec\nrounds: 15046"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "ccf6032292d630b895f5df8eff738d613ed72968",
          "message": "feat: CI check, fail a build on the vulnerabilities of its SBOM\n\ncheck.py, served at /static/ci/check.py, sends the project's SBOM to the new\nPOST /check/sbom and exits with 1 if a package has a known vulnerability of the\nchosen severity or above. A read-only API token is enough and nothing is\nstored. Accepted risks and false positives on the same version are left out.\nAn OSV.dev outage is an error, never a pass.",
          "timestamp": "2026-12-22T15:47:04+01:00",
          "tree_id": "1bfa322e13bf110d72d9a0f974d18b3b4f0a079a",
          "url": "https://github.com/mangrisano/cvewatcher/commit/ccf6032292d630b895f5df8eff738d613ed72968"
        },
        "date": 1797950844339,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 100524.73295377834,
            "unit": "iter/sec",
            "range": "stddev: 0.0000010710304704258538",
            "extra": "mean: 9.947800612012607 usec\nrounds: 41176"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 70138.8083696599,
            "unit": "iter/sec",
            "range": "stddev: 0.0000067900139779594855",
            "extra": "mean: 14.257442110074 usec\nrounds: 10900"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 25289.21363495444,
            "unit": "iter/sec",
            "range": "stddev: 0.0000050191201097335466",
            "extra": "mean: 39.542550212704604 usec\nrounds: 16221"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "ed001b813e368a85c5488de61e02c01db3f10e09",
          "message": "docs: record the demo GIF again, with the CI check\n\nShows version 3: fixed versions, triage notes, history, API tokens and the\nCI check failing, then passing after an upgrade.",
          "timestamp": "2026-12-22T16:01:41+01:00",
          "tree_id": "47e0e20de30074dc30c049debb06b7276f55f06a",
          "url": "https://github.com/mangrisano/cvewatcher/commit/ed001b813e368a85c5488de61e02c01db3f10e09"
        },
        "date": 1797951725959,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 90162.92388465909,
            "unit": "iter/sec",
            "range": "stddev: 0.0000012904081584977239",
            "extra": "mean: 11.091033397267038 usec\nrounds: 29194"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 63771.873512109436,
            "unit": "iter/sec",
            "range": "stddev: 0.000003734857211805062",
            "extra": "mean: 15.680894176805284 usec\nrounds: 20487"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 23039.86019379546,
            "unit": "iter/sec",
            "range": "stddev: 0.0000026237813233625884",
            "extra": "mean: 43.40304114646043 usec\nrounds: 14898"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "d5e950de0de780c75bad838e7dce9af70173e53b",
          "message": "build: release candidates, and version 3.0.0rc1\n\nA pre-release tag (v3.0.0-rc.1) publishes only its own image tag and a GitHub\npre-release; \"latest\", \"3.0\" and the new \"3\" move with stable versions only.\nThe release stops if the tag is not the application's version.",
          "timestamp": "2026-12-22T16:10:53+01:00",
          "tree_id": "b1fca7b5e594c9b640f5739118f8b57772a1e54f",
          "url": "https://github.com/mangrisano/cvewatcher/commit/d5e950de0de780c75bad838e7dce9af70173e53b"
        },
        "date": 1797952274477,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 107775.29323202587,
            "unit": "iter/sec",
            "range": "stddev: 0.000001548950947018017",
            "extra": "mean: 9.278564409443387 usec\nrounds: 26153"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 71322.85140283486,
            "unit": "iter/sec",
            "range": "stddev: 0.000004110691894329893",
            "extra": "mean: 14.020751839434356 usec\nrounds: 19572"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 26456.766179917016,
            "unit": "iter/sec",
            "range": "stddev: 0.000003650993006841505",
            "extra": "mean: 37.79751437494605 usec\nrounds: 15026"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "851211c48c128d5b3c1db3986172a8997de1ed9f",
          "message": "chore(release): 3.0.0",
          "timestamp": "2026-12-22T16:33:17+01:00",
          "tree_id": "c95bb1f0d78ec7b366bc28e1374145973ca7530b",
          "url": "https://github.com/mangrisano/cvewatcher/commit/851211c48c128d5b3c1db3986172a8997de1ed9f"
        },
        "date": 1797953621075,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 91729.09119333947,
            "unit": "iter/sec",
            "range": "stddev: 0.000001248939662302664",
            "extra": "mean: 10.901666930202955 usec\nrounds: 29084"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 64930.949532257786,
            "unit": "iter/sec",
            "range": "stddev: 0.000003345020821449724",
            "extra": "mean: 15.40097607079038 usec\nrounds: 20895"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 22854.474192895635,
            "unit": "iter/sec",
            "range": "stddev: 0.0000027676327800864654",
            "extra": "mean: 43.75510858660893 usec\nrounds: 14965"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "a68cb3f8e5c6a07b9e1ce29a1c97dd2e1fc0e998",
          "message": "feat: teams in the dashboard, with their own chat channels\n\nA team selector and a Team page: members, roles, invitations and every API\ntoken of the team. Invitation links open the sign-in or sign-up form, and who\nmay only read is not offered what they cannot do.",
          "timestamp": "2026-12-22T17:38:54+01:00",
          "tree_id": "041dd58a60b121c386c0f9a2a4110b535417b992",
          "url": "https://github.com/mangrisano/cvewatcher/commit/a68cb3f8e5c6a07b9e1ce29a1c97dd2e1fc0e998"
        },
        "date": 1797957558355,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 126864.10467546295,
            "unit": "iter/sec",
            "range": "stddev: 8.733761419226556e-7",
            "extra": "mean: 7.882450300328427 usec\nrounds: 50946"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 90345.07080741532,
            "unit": "iter/sec",
            "range": "stddev: 0.000003717812252309107",
            "extra": "mean: 11.068672491625543 usec\nrounds: 24378"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 32184.468539642323,
            "unit": "iter/sec",
            "range": "stddev: 0.0000018844442453712914",
            "extra": "mean: 31.07088746139393 usec\nrounds: 18447"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "fccea264b555cb4033f2c350a8dc1376da3e08b1",
          "message": "chore(release): 3.1.0",
          "timestamp": "2026-12-22T17:48:22+01:00",
          "tree_id": "f9f7b2c544bab16e5facdf36bfc3ca11fede3110",
          "url": "https://github.com/mangrisano/cvewatcher/commit/fccea264b555cb4033f2c350a8dc1376da3e08b1"
        },
        "date": 1797958139183,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 147534.49961738498,
            "unit": "iter/sec",
            "range": "stddev: 8.653816164026265e-7",
            "extra": "mean: 6.778075654124247 usec\nrounds: 33825"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 93216.08034996102,
            "unit": "iter/sec",
            "range": "stddev: 0.0000025149398270350638",
            "extra": "mean: 10.727762809224558 usec\nrounds: 28378"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 34460.52506587024,
            "unit": "iter/sec",
            "range": "stddev: 0.0000019886730795354747",
            "extra": "mean: 29.018710483619458 usec\nrounds: 20327"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "e1b453898257e6734f75d6621c4945d5244478eb",
          "message": "feat: instance admins in the dashboard, and the last team at sign-in\n\nThe first account administers the instance and chooses the other admins in\nthe Administration page; ADMIN_EMAILS stays as the way back in. Who has\nseveral teams chooses one at the first sign-in, then starts from the last\none used.",
          "timestamp": "2026-12-22T18:06:24+01:00",
          "tree_id": "257fc4277c4ca09db65c00b71e9987d3540ae9c3",
          "url": "https://github.com/mangrisano/cvewatcher/commit/e1b453898257e6734f75d6621c4945d5244478eb"
        },
        "date": 1797959207879,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 115123.41856835448,
            "unit": "iter/sec",
            "range": "stddev: 0.000001436818525399734",
            "extra": "mean: 8.686329961668488 usec\nrounds: 39150"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 73269.27308088906,
            "unit": "iter/sec",
            "range": "stddev: 0.0000048576591445199725",
            "extra": "mean: 13.648286081615726 usec\nrounds: 19054"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 26657.965371638842,
            "unit": "iter/sec",
            "range": "stddev: 0.0000034942727115713084",
            "extra": "mean: 37.512240190089315 usec\nrounds: 14730"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "f6f113e0bf5324611ff014c2f287b096569e87ea",
          "message": "fix: switch team without reloading the dashboard\n\nThe reload showed the personal team and moved the sidebar for a moment. The\npage now stays and changes in one step; late answers about the previous team\nare dropped.",
          "timestamp": "2026-12-22T18:22:47+01:00",
          "tree_id": "35cee7d21f7127b7fcf25e1a54a9a2f17677a235",
          "url": "https://github.com/mangrisano/cvewatcher/commit/f6f113e0bf5324611ff014c2f287b096569e87ea"
        },
        "date": 1797960189764,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 98719.88419334107,
            "unit": "iter/sec",
            "range": "stddev: 0.000001202177085368342",
            "extra": "mean: 10.129671526371713 usec\nrounds: 40606"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 67897.7816292578,
            "unit": "iter/sec",
            "range": "stddev: 0.000004143347208606608",
            "extra": "mean: 14.728021682067599 usec\nrounds: 19832"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 25089.083375902537,
            "unit": "iter/sec",
            "range": "stddev: 0.000002562693224081276",
            "extra": "mean: 39.85797268944771 usec\nrounds: 10289"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "dbf12303048b614a2b07b55680acf3a9fc49d22b",
          "message": "chore(release): 3.2.0",
          "timestamp": "2026-12-22T18:26:22+01:00",
          "tree_id": "848b3e201fb6c280bba2b4e5fe277980f4822176",
          "url": "https://github.com/mangrisano/cvewatcher/commit/dbf12303048b614a2b07b55680acf3a9fc49d22b"
        },
        "date": 1797960400915,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 192763.89679991212,
            "unit": "iter/sec",
            "range": "stddev: 7.12448363908592e-7",
            "extra": "mean: 5.187693424967407 usec\nrounds: 47437"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 120391.77324977281,
            "unit": "iter/sec",
            "range": "stddev: 0.0000030075888167858364",
            "extra": "mean: 8.30621539168904 usec\nrounds: 26092"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 45674.98790351197,
            "unit": "iter/sec",
            "range": "stddev: 0.0000019124421913179825",
            "extra": "mean: 21.89382079558492 usec\nrounds: 17321"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "872022ca5bb8e74774b8d2a835178a02a9387567",
          "message": "fix: update the dashboard when a new asset's scan ends\n\nThe overview, opened while the scan was still running, kept the old numbers\nuntil the next visit. Pages now say that a scan is under way and reload by\nthemselves when it ends.",
          "timestamp": "2026-12-22T18:34:21+01:00",
          "tree_id": "344aa0e455befdf39e7bd8fd09de70f2d0d78363",
          "url": "https://github.com/mangrisano/cvewatcher/commit/872022ca5bb8e74774b8d2a835178a02a9387567"
        },
        "date": 1797960883114,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 142654.67641615606,
            "unit": "iter/sec",
            "range": "stddev: 9.889022242602178e-7",
            "extra": "mean: 7.009934936046352 usec\nrounds: 41513"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 91830.2305055389,
            "unit": "iter/sec",
            "range": "stddev: 0.000003376966246730846",
            "extra": "mean: 10.889660131471446 usec\nrounds: 25860"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 33285.20433342264,
            "unit": "iter/sec",
            "range": "stddev: 0.0000025105208748631813",
            "extra": "mean: 30.04337873317097 usec\nrounds: 18818"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "e51cc3ba433aa0c6a95d15e0df8513830e0a3921",
          "message": "chore(release): 3.3.0",
          "timestamp": "2026-12-22T19:25:46+01:00",
          "tree_id": "09aacdba77a7cf74413ca2d3a627db7adf671478",
          "url": "https://github.com/mangrisano/cvewatcher/commit/e51cc3ba433aa0c6a95d15e0df8513830e0a3921"
        },
        "date": 1797963965698,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 189491.83141144755,
            "unit": "iter/sec",
            "range": "stddev: 7.604761187718008e-7",
            "extra": "mean: 5.2772723370258605 usec\nrounds: 44735"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 124927.6891426252,
            "unit": "iter/sec",
            "range": "stddev: 0.000003205443882897907",
            "extra": "mean: 8.004630573597964 usec\nrounds: 25120"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 45480.62304074812,
            "unit": "iter/sec",
            "range": "stddev: 0.000001476647059538536",
            "extra": "mean: 21.987385685197307 usec\nrounds: 21712"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "0fbe06f3db8b7323c353826446b81da51d2443f6",
          "message": "feat: tell admins apart in the notices, and delete delivered emails",
          "timestamp": "2026-12-22T19:44:08+01:00",
          "tree_id": "854d6288c4fddc2a282ee508598df665c960a2d7",
          "url": "https://github.com/mangrisano/cvewatcher/commit/0fbe06f3db8b7323c353826446b81da51d2443f6"
        },
        "date": 1797965079755,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 146717.6274519936,
            "unit": "iter/sec",
            "range": "stddev: 0.0000025793695783145874",
            "extra": "mean: 6.815813596271536 usec\nrounds: 39570"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 93198.98380971765,
            "unit": "iter/sec",
            "range": "stddev: 0.000003988291604876774",
            "extra": "mean: 10.729730723691992 usec\nrounds: 24525"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 34314.39267634218,
            "unit": "iter/sec",
            "range": "stddev: 0.000002196712257017044",
            "extra": "mean: 29.142290508595924 usec\nrounds: 18743"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "649570757ad173f146e2a2cf75a08cd06d4b9011",
          "message": "chore(release): 3.3.1",
          "timestamp": "2026-12-22T20:22:25+01:00",
          "tree_id": "8302a5add1f6e885336fdacc3f85aa7efcc9d864",
          "url": "https://github.com/mangrisano/cvewatcher/commit/649570757ad173f146e2a2cf75a08cd06d4b9011"
        },
        "date": 1797967368572,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 109618.22880386426,
            "unit": "iter/sec",
            "range": "stddev: 0.000001787478149076488",
            "extra": "mean: 9.122570314370451 usec\nrounds: 28849"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 71275.79804607213,
            "unit": "iter/sec",
            "range": "stddev: 0.000004645522241990301",
            "extra": "mean: 14.030007764397217 usec\nrounds: 18675"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 24420.506352088534,
            "unit": "iter/sec",
            "range": "stddev: 0.000003479233502434771",
            "extra": "mean: 40.94919186286554 usec\nrounds: 14698"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "0470360ade82171f7ce978946a368d5c66b7707f",
          "message": "chore(release): 3.4.0",
          "timestamp": "2026-12-22T21:39:26+01:00",
          "tree_id": "1ad58e9e037023f78ba53da3fbc02732af854ec4",
          "url": "https://github.com/mangrisano/cvewatcher/commit/0470360ade82171f7ce978946a368d5c66b7707f"
        },
        "date": 1797971990041,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 87540.491194623,
            "unit": "iter/sec",
            "range": "stddev: 0.0000013622096056196925",
            "extra": "mean: 11.4232852289664 usec\nrounds: 41195"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 63065.088278070194,
            "unit": "iter/sec",
            "range": "stddev: 0.0000047668700937960465",
            "extra": "mean: 15.856633635249077 usec\nrounds: 19860"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 22606.58951034103,
            "unit": "iter/sec",
            "range": "stddev: 0.000002682036352386457",
            "extra": "mean: 44.2348899882738 usec\nrounds: 14653"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "403f9431c480c18c82a451dd73bf73ffb5f24867",
          "message": "chore(release): 3.5.0",
          "timestamp": "2026-12-22T21:57:08+01:00",
          "tree_id": "eb26b83be519f05732486dae7b8e97b42072323e",
          "url": "https://github.com/mangrisano/cvewatcher/commit/403f9431c480c18c82a451dd73bf73ffb5f24867"
        },
        "date": 1797973045995,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 177959.3321519592,
            "unit": "iter/sec",
            "range": "stddev: 8.203030851209823e-7",
            "extra": "mean: 5.619261366670568 usec\nrounds: 40491"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 104689.7383179951,
            "unit": "iter/sec",
            "range": "stddev: 0.000007912714583566422",
            "extra": "mean: 9.552034574415497 usec\nrounds: 25221"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 43636.796281744384,
            "unit": "iter/sec",
            "range": "stddev: 0.0000015719208052188745",
            "extra": "mean: 22.916439454982484 usec\nrounds: 20332"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "27801c0585039933b35ccea57e162d29cc4adecc",
          "message": "chore(release): 3.6.0",
          "timestamp": "2026-12-22T22:06:17+01:00",
          "tree_id": "f3cddad70347bf8317fba404316c99b295ca0eba",
          "url": "https://github.com/mangrisano/cvewatcher/commit/27801c0585039933b35ccea57e162d29cc4adecc"
        },
        "date": 1797973597708,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 87273.49811890957,
            "unit": "iter/sec",
            "range": "stddev: 0.0000015448475650405338",
            "extra": "mean: 11.458232127208955 usec\nrounds: 39655"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 63535.24408093876,
            "unit": "iter/sec",
            "range": "stddev: 0.000003734315935959019",
            "extra": "mean: 15.739295795040638 usec\nrounds: 21356"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 22712.66548211425,
            "unit": "iter/sec",
            "range": "stddev: 0.0000034911214082915865",
            "extra": "mean: 44.0282978141636 usec\nrounds: 15006"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "15894df9edb3c8e85c070eabf69ba401929572ee",
          "message": "docs: list two-step sign-in and service status in the README",
          "timestamp": "2026-12-22T22:08:17+01:00",
          "tree_id": "ec11f86b933d708f7ade4b7a2201556c4b8f76b1",
          "url": "https://github.com/mangrisano/cvewatcher/commit/15894df9edb3c8e85c070eabf69ba401929572ee"
        },
        "date": 1797973719806,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 113877.52014526268,
            "unit": "iter/sec",
            "range": "stddev: 0.000001192502531256075",
            "extra": "mean: 8.781364388023162 usec\nrounds: 36162"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 72084.13981445435,
            "unit": "iter/sec",
            "range": "stddev: 0.000004517179528646815",
            "extra": "mean: 13.872677159969099 usec\nrounds: 19282"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 26722.013618467423,
            "unit": "iter/sec",
            "range": "stddev: 0.000002971492361421072",
            "extra": "mean: 37.42232955486955 usec\nrounds: 14468"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "1b571a7ecdb93830f44334fac519bba6218b8d75",
          "message": "docs: say what CVE Watcher does in the package description",
          "timestamp": "2026-12-22T22:10:00+01:00",
          "tree_id": "9a0d2e8b39fa7db8e367b5fbec3a22dbbd715fb9",
          "url": "https://github.com/mangrisano/cvewatcher/commit/1b571a7ecdb93830f44334fac519bba6218b8d75"
        },
        "date": 1797973836154,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 150646.76222358082,
            "unit": "iter/sec",
            "range": "stddev: 8.051329580420438e-7",
            "extra": "mean: 6.638045087991075 usec\nrounds: 42783"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 94001.69103436887,
            "unit": "iter/sec",
            "range": "stddev: 0.000003147759211963121",
            "extra": "mean: 10.638106495705276 usec\nrounds: 28311"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 33470.36708677396,
            "unit": "iter/sec",
            "range": "stddev: 0.000002065956535405861",
            "extra": "mean: 29.877174558840043 usec\nrounds: 20400"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "8c15468281bb14de4136b9436db5c799386b6f5e",
          "message": "chore(release): 3.7.0",
          "timestamp": "2026-12-23T16:06:49+01:00",
          "tree_id": "08847fd5ee7467c1f2a72eab421046d56e91e332",
          "url": "https://github.com/mangrisano/cvewatcher/commit/8c15468281bb14de4136b9436db5c799386b6f5e"
        },
        "date": 1798038428786,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 181230.34606124126,
            "unit": "iter/sec",
            "range": "stddev: 0.0000014780622546429782",
            "extra": "mean: 5.517839709151582 usec\nrounds: 42635"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 117290.90451254557,
            "unit": "iter/sec",
            "range": "stddev: 0.000003261089664111185",
            "extra": "mean: 8.525810284744107 usec\nrounds: 24969"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 44716.74003781235,
            "unit": "iter/sec",
            "range": "stddev: 0.0000011808022999639728",
            "extra": "mean: 22.36298976970152 usec\nrounds: 22971"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "dc89610aec6d603cbc0582e31a1cfd39e3edeea7",
          "message": "feat: projects in the alerts, and updated from CI\n\nEmails, chat messages and the digest name the projects that use the\npackage. check.py --project NAME --update updates the project with the\nSBOM it has checked, whatever the check finds. It needs a token that may\nalso change assets; without --update nothing is stored.",
          "timestamp": "2026-12-29T18:47:07+01:00",
          "tree_id": "8609d07a21f5781c6b73d600c7d73e9589563473",
          "url": "https://github.com/mangrisano/cvewatcher/commit/dc89610aec6d603cbc0582e31a1cfd39e3edeea7"
        },
        "date": 1798566449744,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 127964.42807945996,
            "unit": "iter/sec",
            "range": "stddev: 8.324358464952415e-7",
            "extra": "mean: 7.814671741267398 usec\nrounds: 39609"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 89836.49869656135,
            "unit": "iter/sec",
            "range": "stddev: 0.000003287206275021231",
            "extra": "mean: 11.131333194291962 usec\nrounds: 23974"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 32994.22231358147,
            "unit": "iter/sec",
            "range": "stddev: 0.0000020499881628253856",
            "extra": "mean: 30.30833672925724 usec\nrounds: 18748"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "4f2347bdb07e2d24661d0a2d8d1d63bee27bbb6f",
          "message": "chore(release): 3.8.0",
          "timestamp": "2026-12-29T18:52:08+01:00",
          "tree_id": "f96b7b11e4753d1b16d13cfa50b5af096b80de9a",
          "url": "https://github.com/mangrisano/cvewatcher/commit/4f2347bdb07e2d24661d0a2d8d1d63bee27bbb6f"
        },
        "date": 1798566747922,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 125155.32497045767,
            "unit": "iter/sec",
            "range": "stddev: 0.0000011757813438345183",
            "extra": "mean: 7.990071538994007 usec\nrounds: 42690"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 88192.90023938265,
            "unit": "iter/sec",
            "range": "stddev: 0.000003993939273252066",
            "extra": "mean: 11.338781208982724 usec\nrounds: 15997"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 32301.995656181414,
            "unit": "iter/sec",
            "range": "stddev: 0.000001703966079497528",
            "extra": "mean: 30.95783959120918 usec\nrounds: 17711"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "49699333+dependabot[bot]@users.noreply.github.com",
            "name": "dependabot[bot]",
            "username": "dependabot[bot]"
          },
          "committer": {
            "email": "michele.angrisano@gmail.com",
            "name": "Michele Angrisano",
            "username": "mangrisano"
          },
          "distinct": true,
          "id": "56a31d42ee2803e965a19db1600b5e07e6597e16",
          "message": "build(deps): bump softprops/action-gh-release\n\nBumps the actions group with 1 update: [softprops/action-gh-release](https://github.com/softprops/action-gh-release).\n\n\nUpdates `softprops/action-gh-release` from 2 to 3\n- [Release notes](https://github.com/softprops/action-gh-release/releases)\n- [Changelog](https://github.com/softprops/action-gh-release/blob/master/CHANGELOG.md)\n- [Commits](https://github.com/softprops/action-gh-release/compare/v2...v3)\n\n---\nupdated-dependencies:\n- dependency-name: softprops/action-gh-release\n  dependency-version: '3'\n  dependency-type: direct:production\n  update-type: version-update:semver-major\n  dependency-group: actions\n...\n\nSigned-off-by: dependabot[bot] <support@github.com>",
          "timestamp": "2026-12-29T19:04:26+01:00",
          "tree_id": "21d4e5229e312df68f801fe67945372cbfa13459",
          "url": "https://github.com/mangrisano/cvewatcher/commit/56a31d42ee2803e965a19db1600b5e07e6597e16"
        },
        "date": 1798567499664,
        "tool": "pytest",
        "benches": [
          {
            "name": "benchmarks/bench_perf.py::test_cpe_matches_name",
            "value": 147406.40604891602,
            "unit": "iter/sec",
            "range": "stddev: 8.856745352473648e-7",
            "extra": "mean: 6.783965682388019 usec\nrounds: 39688"
          },
          {
            "name": "benchmarks/bench_perf.py::test_version_affected",
            "value": 97029.33912527295,
            "unit": "iter/sec",
            "range": "stddev: 0.00000392424738749",
            "extra": "mean: 10.306161095345777 usec\nrounds: 24321"
          },
          {
            "name": "benchmarks/bench_perf.py::test_match_pipeline",
            "value": 34704.129950981536,
            "unit": "iter/sec",
            "range": "stddev: 0.000002022613295054657",
            "extra": "mean: 28.81501427675806 usec\nrounds: 19192"
          }
        ]
      }
    ]
  }
}