//! Committed deterministic golden-vector tests ensuring wire compatibility
//! cannot silently drift across refactors for `PQK2`, `PQV4`, and `PQS1`.
//!
//! Each vector is verified in BOTH directions:
//! 1. Deterministically re-serializing with the fixed test seeds/salts/nonces matches
//!    the committed Base64 bytes (and SHA3-256 digest) bit-for-bit.
//! 2. Parsing, decrypting, and verifying the committed golden bytes recovers the original keys,
//!    plaintexts, fingerprints, and trusted comments.

use std::io::Cursor;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use pqvault::detached::{parse_detached_signature_pem, sign_stream_deterministic, verify_stream};
use pqvault::envelope::{SignatureStatus, open_bytes, seal_stream_deterministic};
use pqvault::kem;
use pqvault::keys::{
    Argon2Params, parse_encryption_private_key_pem_with, parse_encryption_public_key_pem,
    parse_signing_private_key_pem_with, parse_signing_public_key_pem,
    serialize_encryption_private_key_pem_deterministic, serialize_encryption_public_key_pem,
    serialize_signing_private_key_pem_deterministic, serialize_signing_public_key_pem,
};
use pqvault::sign;

fn hex_str(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const GOLDEN_ENC_PUB_B64: &str = concat!(
    "LS0tLS1CRUdJTiBQUVZBVUxUIFBVQkxJQyBLRVktLS0tLQpVRkZMTWdFQXZydkhjK1FJUUtPWnpwVWVheFdldDFvY2lnWmNnSUxE",
    "Z1pXdnBkTXFqWmttTTVGbVcwZDdkSXNmCitJRmh1K2E0N0xhQThDbW8wWkJwTThLVlV4UWRLTXlhMUtwaU9iTytjTWx4QndOVk4y",
    "WVNmMVc5Q2dOTStOZ2EKUGtsMmNUS2IrZUpNS05SbStOUXhETHk1SUFVYXcweGJ0ZmE4YXBVWkxTbzNFc0Z4bjRjOXVibWF2WW15",
    "QVZCZQo3ek9qbDN4eFV0c1VqRXhzUjlpdFdIUEk4UlUrNWpPSWkrWEFia3d4bnVZMTAvYUI4YXRKOUJkNjUyYWxkbUxNClBhVU42",
    "OXdpODlLcW5nVlZGSGJKSUtJcmVZR0svK1NXRElpMWMzZWJOR2dyQUpXNU9Yakx6aWtWcFpkbFZFSzQKYVJlREYzTXhPMFdFQ3NR",
    "cUtjR01zS0o1cXJhZFA5QTlhdlZOdjJDdDFkTlZOY003QkdqQTRQSXNTTXJLV0x4agpmYkNFdjFhajJmaEg2MmtxMUxBMlFtRjg4",
    "OHNCSStndE5uVzhDa1JzWmVtQUF1WjJ4MGVYYVFHaWk1azlHNnRxClhJZTJOOGs3NXpkNEw3cUlKa1lwdmphaG1QS2I1cHV5ZGF1",
    "LzJ3VjFJbHVNVjZka3RKcUNBdU5XR29wMVFNQXcKeFdXbXFKdXFpbnVYRDlLS1VlUkExNmFsWTNzbnVXU0s2RUcrbEJWSGFCUklo",
    "c29nT295UTByQ0RyOHhNVFdFSwpIQlpmdFRNQzBLSVRCYUJheXpzeDFNeHBqV2xHRktWU3FtaVlEZ0lQMXFoZDBVeWlKVnVDUVBw",
    "cGF3cWtLK3FICnBkUTdNWXBSZm1xVkN1QjlKMUFEZlNlcW5aVy95VWw1cHlveHJiQVRPOXVvL1FRVnEyTlErdFZ1clF0czR6S1gK",
    "ajZHL2MvR0dDckFJMlZxT0tzc25DT1BJTktLOC9OWXpPaG9nT0lHTXBpSjg3Y05LemJuTkhBeXVYQWFYRW5LcApBWE1sQnh3Yjd1",
    "Y3NFY21xK1F1Y2NsUTlyVXBEZVh2SThWWmRUMm9ram1SbDRYTjVpdlFFUlpkWVd3Zk9Kam1MCmxJeWllQWV4MlBSOEdGY01pQnRP",
    "SGZPYkNETkp6am1qZjRSVENLRW04VEd1VTl2SnJJbXV6M3ZQOG9COEp5RWwKTW5ZUmNJRSsrT0s2QzdITDNrZDdHM0VvYVBBbS9o",
    "SnRCcVBGaTJiRWJnVWNpS2lRcHlTdGFISEMzNVM4QzRVVwo2WkJzc3l5Yk5YcUllK3VyMjdvMFJBTW94Sld0Q1NrWDBOclBzQUtr",
    "eWVrdGFsUytydmVjM2t1UUw4UVY3L2gvClJoSThLUGl2UzdpR0dOZUZsQUkrZ1l3dmtsZUYzZ2R6NXNFTzBoclBIbkpNTVZSdE5u",
    "dklTL09RMnlzbFE0a24KTjBXajJzaFFzVmFpcmxJQkRra1B4NGRYbm1iRlJ6Um5qL0dmMmJXQVFVSmN2RFZ1SlhBUmt5dVc2RGtL",
    "NzZaSQo3bHFLc2t1bEo4UUN1TUp5cTdFaGtvSjlhRUc3N3JDVUVMa1BPMHNnVnlSd0EyZ2NPL1VFRDZ4bUNUcE40Q21FCmNLeHpv",
    "UnFsQmhLcWlWYklkUHhaOEtSbXFwTi94RE4wajZmTUxSa0d4dE5sb090YnIySzkxcklpVGVzaFZibDYKczVXU3ozY2JtVE1WN2FV",
    "V2hQS3JOWmd2aEhKUkxERy9CSXduRDZxVytvQ28wNHM3RkZpOFkxeFRwZ282SnB3Sgo5TkF6L2Z6SzZIWVRhamk0R3NscDJGbkpK",
    "bVpUOUZsaDZ6U0R5dk1QcFB0RExYY3djSGV3QUhPbkhEY1prZVFhCkVqTTF1Zmg3WTFrZnlVVUNpVnVNZWNKWGJvQllnZFRDOURV",
    "SGpaR2hkSXRXQi9JNFI2a0prd2xyNVpnMXBCVzYKYVNBUmk0Z2lFelpjd3N3aGd6Vy9ZTWFiNGR4VWtYeXNsUkRLWVVadHZzcDZM",
    "d1NDaStxbHcxR1QwUW5RanRrdwpLUGhGTFNsNGFlZDZ6QlB2SmlnQlJMU0F2cWNwNmpJREVEUjMvNlJXcmJZaXFDY1l2dThmdUJZ",
    "QU5NUFJ3Q2xyCldzNmhqL2s1c0hGMDhycEZsZEpaNEVxdHpGeFZhQT09Ci0tLS0tRU5EIFBRVkFVTFQgUFVCTElDIEtFWS0tLS0t",
    "Cg==",
);

const GOLDEN_SIGN_PUB_B64: &str = concat!(
    "LS0tLS1CRUdJTiBQUVZBVUxUIENPTVBPU0lURSBTSUdOSU5HIFBVQkxJQyBLRVktLS0tLQpVRkZMTWdNQUVObFpDVmpnV0tqd0Zi",
    "ejhUbXh0VzVrUFh4WUVoeG1YWTFRVmJwdEc0Qzc2aERNcmRLMXBhbUFMCm0wam5GcWltM3piNXkvSVVLTzhEelRaZ1E3b0R6SXFz",
    "YmhPejYrRnFmaUx5c01qZURHc3NSRWp6KzhNNjY4RE4KbTY3QWRSeG11MU1qN0RKMElJOGxiUXZzdG9MUi9QTCtuVWxqcWg4TXNz",
    "YXlHbFJNY1dHeEZGV2tUM29ZTXJDQwprWjlyTUFkRWZCdXZLMWVtQm1Jb0laTGFLcXl3ODU0TnJyS1BmMnVpYXJwQ2Nwc0pDeHdN",
    "TWxsMWE5b25WZGxuClNiZG1sNHVHNElaK2VUeHBDTExZQk8vcG9zTm1jRlZPdllGbVVGcitJYmtseVdSc1Q4WkNjdVUwYm1kSVZW",
    "aUcKbVdjbENRdFpjeUIxb0oxM1BVM0wyTmJ4ZnlaaEwzZTlJZXN6SEFIN3FQeVNwZ29PZDRMd1F1QXhLRVoxWE1ERgptc09ZV3BY",
    "THg2cUpJbldFQWFGMUMzcHpQTHJpdDFNTU5hVno0amZBeTJ2QW9vOTVQNjRhbEtwcXl4Y3U1cjVaCjFyYThBWXkxNzljbzlWTlJJ",
    "N3BBdXlNQ0V3T013Y3B6ZDhxS3d3L0hhaC9tdkdVTytIT0JSRFBpME55Q0pvWmoKbklmNTk1M0l3clZMRmduYnczbWF1VnZhUWRK",
    "SktIL3hZd1luVVUzc0Y4U0xUVEswZnNCN0lHaGN5YWpIbTljNgpXclVaWmN6TU5mWjE5enZqSk9GNURjbWl6b2ZIOHVwcWRkbG1C",
    "L3RTSC9qZk5Nd09BQmE3S2hNanN5dzdTTE9CCnlibk5Db3c5aExXRlVYVHZaWmo5d095UHNzcVFOR2pGYkp3N0dvaU5NbWVkRmN0",
    "cktUWDVRMTNQMWpCc1hCMCsKNmMwOFdMVHVpNktIQ3pJdG5OUG00VzBpdXhNdTRvazQ3aEdFWXFGaEdabnN0RXVHSkVLa2tzZ05y",
    "U3VZWkROWgppM1VwcTZ3aGFydFlWZ2RPcVVJMVprYW54aDZOSFFITktMQXZrSUUwY29ua3hHeERvZUw3VnVnVzM3Y1BhbjMvCmVl",
    "YmY1ekYyR3l2Q3lHNHJlTy9YbDN0aXRnZlN0ZWJTT25ucmxrOEFjYW9RQkY0VFowcjlEdEo5ejFvSzdzUXQKM281VEpSeDN3WTZF",
    "WktPNnVWcXIyMzc3SllWZ1k2VkZVNkZvanZNVGpQbHBTUXdQT2FTNy9QVEpsSEgyY2JiMAowVnRDSEliK2RFWlBpeG1zUUdZOUtO",
    "eEJnbUJ2Njl6aU5aZXpldjh1QXkwb1l6dENGeTJXU2lxN3lDdDJLT3ZzCmhUdWNjZ2NHL1czNmhwWWtJUGZjWllmNDVQYmZnMXEz",
    "REpYcm55L1hhazZuZ1RSWE45RFNnU1pqMGYrYVd5YzgKSlRZRVdIeEcwTk40UzJESmZYMjUwSnVpL1FwUHpNT3cwU2Rzb21PaDQw",
    "MjZMV04vbFRiWXRJdzIvUjNGYVYwNQo2cWpTNzVoUDVveENLNjgrZnNuRzFNakJibGgyaThzdGRQd0N1dWhDdTB6OThCd1UreDFT",
    "cE90RmxEV2pLNHhuCk15bGpUbmsrL3JVUmE1Q0IzY2dueXhvR2ZVUFFTZmlNN2ZNcjFNMVdYclU3TW9NeUV0cHJ2c1d5T3hneVJD",
    "bEwKUVc1cEpWc0lHamp1Z2I3RWFrKzR6a3MyenZrZkIwUFExT0tUU0JITmpPUFNvMzRUTGtxcXIyaXFKbU5rTDE3eAo4WHdYWHd0",
    "SUc3M3RmcUZpUVlrcFQ1VzJDVkhCZEhJQUthY1hiUlpLUlFDemNpd2dHa3o0WHAwVlhYcVY3MjBOCm1qTTgwQ2lMQmIzeU1tOUsr",
    "a3dDOWV3Wk85TDNYOWMyUFcrY2VMaDFzbHA5dm9JR1hIUEVPbEkvMFNUeXlRUXkKUk03bWo1TytkWWJkRTVuRWhNSEVIc1h5d2pO",
    "WklOTWFTZ04rZmVkUHo3eTVhampnR0d0WFV6RWtRSGhBMy9SWgpJNnZJYUJEVkRvaVp2THQrWFptMFhxak9ubG91TXlIV0VVMWFF",
    "VFgwQ2plUWVjWkZ2bEdyR2ZhZDk0UUNESkZKCjd6Y1V5MGRQelBFS0N5akZMM1R2eUw3RDE3NEhDMEZOM3ZxSE9PeXhSc1FJSU1s",
    "SmhmOUlIRExDMkZicksrakoKMWJ6M1QyZUJOeGNPU0Vtb0FuNFY5NXpkbUovN0EwditiTzAwbXBwT1pUNDdaVzllSkFOU05DQkc0",
    "WTJoV2Q4SgoyUTdFVUF5VEd1Nnl6bTk5NVgxZlhDNkVFck0yWGszNllMZEJMSE8xeWZmNlZCakVGcFlNVElxVnFmMzc2Z21BCldK",
    "NEVZRXZwdFpyUjRJTVBzTWJHVlpyVjA0ei9adTZhd1hoVENOM1dHMVFKRlBwblJ3amFNZC85Sk01UkNFUzgKYUFnMitKODdPZWlr",
    "anNVNnhDYUNjRXNNZ2ZHN25aVzR6ZTFxZExhMkRKUldZSUxtWVllQ0QveDduRloyQ3FnVgpMdW5IaUlTWEc2dzlQeTNrZGlkdlI1",
    "eEtaZ1NKL09MZGxheGVBWVNDeXBsZWhoLzFPNTRwVm5OZi9iaUlhNy9vCnFBOGhTUUZzaktrSXg3Q1dxcjZJdmpFVDBIUHc3UDEx",
    "ZWtWeHpRSXVLM3ZJVi84WWFKbnVENjNacEthd2NNOHMKL3VNeTdTK2JOckxTZkVjR3FzbDJSSGJ5dWxoVFhuNDZtYWdzR09OU2w1",
    "ZU9ENHdkNHVvSGFXQWtiVmZXRlo4aQo4RDJpQ0RtTEtpdEVPS0RmckZxbTZseDFlTUIyUDdZMzFhaEhsRGN5UFNPYVJkRFd1dFdj",
    "dk9GQ0pqOXVnbjlHCk51bEpPR2tvL25ZMnpNR3NSSTBab09QRU41b1dJbzd1U2E3ZUtJd1pBbGc2VFhOeDQ1MnVwWWNQVHhzTWhR",
    "NloKTkJkRldwUGRkWFJsWm9pZDdZVjdyQmlvRUxIMHQ0UHRDRjdrNnJ5NmY0dDU0WHl5MUppT09majhEZWVLRE9ENQpqQWNraFVH",
    "Vm96ZkhVaThyaG9PaHFJVDdkUE1GUEY2R0Z3MGVNcGgyWWhuUzhhM2tLSGtEOUNPTmxTSlAzRk81CjU1ZWVMakt3TlYzc3BEd0tW",
    "dEVFU1ZoNVJTVEVoVld0dWNxZjFRTkt0Z21sK3NFYVZWZWQra2xHeGFPQ1RrVUkKTzFFUSsrNjQ2c3NYNFY0c3NUZnpNN0FCNVNo",
    "QU9Jck4venJTdDNLZ0FKQnUxQy9TMzlGaEFkRTZidFpzczBkeApXbnNHMEM2djhvQjhoWUxqMDAva0RDWDZXK2lUN1AzY3pkNjBX",
    "UGRwN0hRTElMWFBaYUo4bEtjM1M1dmxlY0VqCmZsUGt1em5mQnh1UE5vY1UzMmFhbS9RbitZbnBDOHgwaVFRTmVnZFBtUGdiM3E2",
    "eEtyS2dtcVgwZW1kWmdDLzUKVmZqY0xTb1VwY21kSTc2WCtHUVNmL2s0TkZXazhBPT0KLS0tLS1FTkQgUFFWQVVMVCBDT01QT1NJ",
    "VEUgU0lHTklORyBQVUJMSUMgS0VZLS0tLS0K",
);

const GOLDEN_ENC_KEY_B64: &str = concat!(
    "LS0tLS1CRUdJTiBQUVZBVUxUIEVOQ1JZUFRFRCBFTkNSWVBUSU9OIEtFWS0tLS0tClVGRkxNZ0lCQUFFQUFBQUFBQU1BQUFBQk16",
    "TXpNek16TXpNek16TXpNek16TTBSRVJFUkVSRVJFUkVSRVJGWjUKQ0cwdldlaVZ1V3cxR25MTDZTbzREazRVNyswQjN5MWFNOUxX",
    "cnd3a3hhOFcyVmM0YldsUjNqVW5wN0s5eUE9PQotLS0tLUVORCBQUVZBVUxUIEVOQ1JZUFRFRCBFTkNSWVBUSU9OIEtFWS0tLS0t",
    "Cg==",
);

const GOLDEN_SIGN_KEY_B64: &str = concat!(
    "LS0tLS1CRUdJTiBQUVZBVUxUIEVOQ1JZUFRFRCBDT01QT1NJVEUgU0lHTklORyBLRVktLS0tLQpVRkZMTWdRQkFBRUFBQUFBQUFN",
    "QUFBQUJWVlZWVlZWVlZWVlZWVlZWVlZWVlZXWm1abVptWm1abVptWm1adEY5Ckh1cWplMUFyb1kvRTUzblpxWHNueUlJUjZWMWxp",
    "ZnYwbW5xL0U4b2hWdWJrKzV6bTNRd0lLTytiT281N0RjWnQKYWpMQXlJeE9PTi9DcENMalB5NTJyWUVEVFlQQkg0LzNUTW8yRDJL",
    "MAotLS0tLUVORCBQUVZBVUxUIEVOQ1JZUFRFRCBDT01QT1NJVEUgU0lHTklORyBLRVktLS0tLQo=",
);

const GOLDEN_PQV4_UNS_B64: &str = concat!(
    "UFFWNAQAAAAQAC+MpqqqaWIalsM8RrCZV9flv7cA+CVSQgqko6XfzJKRVSxlrj/GDFjfGh5P7gsMrh7C6n/Rl6+lyW1Mr4fC7pSd",
    "nvgo2IkpY4UpvY5mYoFFZ++QSrJfmFxYRPLD/n98jAp/KHt4GuQ3igfp2RtXuLHsHj1R3blSEnoh9tfBH8lMw835ZQTst6bjqmCO",
    "Z/jQQ+MvXNrJ55vNtqsi5z/hEXIm5cuAZATr2haNYxMH9Z4VOd6TDdqNwWkaK68Q3JV+UenxUxbEyV9O0AHtlo4lqTHHWPT2Mre7",
    "RtayGO7YOqAVvzEO2qrAzOP0L7JVJTQPk75U1vRQvQYiOnnPzNqE6/mqj/XhHQXB5kozUnxrxLhYeAtip+Mdhu3mrWhx4d82oL2Z",
    "nTgOcpbW/W+giuJw1xUHYoNPgN5t4UgIX0heW3vG5uYRXlNhffqSYj0VZTqYNvxXsbcD4quAdeSoDHXnA6ScWtFK/XmWdSlpiRP7",
    "DlQp74AF/mRXIB4YgSRYAGr0cwK0gzxSDD2w+M6geF696nLK3BrLyzWE/M+xlly6PEnjTSIhoLO6VYVbQhwElj60xmdyQjWe7Xm0",
    "qrlMOhPHiltdXGWFbXg0He0oRtMQXcvvmI/5WRO+51jMvuUTytGSBAF8ujeKumP9L1r6svWfKbMDaVaNksWz8n94mGc1LPVdQ3kh",
    "5k40JT6beEAi40XB/0U2bSGc6N84ilAQFISJbebwrBwvqyObB+wziv38tbENDfve7H9y5QPgWMYLw0etY/FH15weg99CWmR9vsLS",
    "OW0hzH3GQdGRLXNVFuzNprdNrUFJ+IZsOD2Awyukz9suIONFbDokD4YbjeMIHNjZEG1+pOfMuiOB/dhyx5UAHWYQfaJozeuzaZTP",
    "OMutJYl2Xs4Lhv8iJ7QUnuqLS0EMDPohnAygmvXrwaUAIVSih7o+rPpzA5PtfBdV5J9i2w/DSXnd7aC9xvXLTq9jW1oXmgv0Aikh",
    "s8juAo1sPfrHwFRwtyJ7zPUgEme0DRx80yZUBgdMBpctUtYi2PfpR7ro1KyAosQsuvhHIwrjSvC/jTaIzWoevGqi4aqBkY024zkx",
    "/VgAjXpD19F/MoF1tRiUGuGm11uu409qWijDcgiG84fwxKuc0Rwn+37koXk2w1NxkTHO15ONBIMzLXksrQEa5YH9LDfRDM2VuAQO",
    "VOl8frB+0u6+qDr5H7wCnC98XyfbN9cXyalSAckoK+mNZ9c27XwweBVG1jdo2RAkLwYM+vM/j1TXXqpqOY3q4BUqkOIdknptYsax",
    "kbqzNL/Ypsrr8EdVwDorSUrdE/uRnwri3LB9/YJt1HdzB2roSuq5AqJEtBk5I7iXc9yqXXo9AniTYljuJ/nfRRGqFzLGtK7lXZfl",
    "dd+MkLTGvydKTHWZKmMFR58fH9AdoqvutH6qfD/9JMzrgN3oDbw3w9biZndzOkgvHPV5q6RaELodHvBtkfyiqp7QoRUFFWUxVUBd",
    "CxjLmmeIiIiIiIiIiIiIiIiIiIiIAQAAACmo0wvcgIg7fESV3zacsGClWLI7ETEt/Y7eHLYY7mawdw9FgrYzQhB/lw==",
);

const GOLDEN_PQV4_SIG_B64: &str = concat!(
    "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",
);

const GOLDEN_PQS1_B64: &str = concat!(
    "LS0tLS1CRUdJTiBQUVZBVUxUIERFVEFDSEVEIFNJR05BVFVSRS0tLS0tClVGRlRNUUZISXM2UWxVYkN0eGJBb0U1dStWQVdBQlJu",
    "YjJ4a1pXNHRkbVZqZEc5eUxYWXdMalF1TUV1RmUwdHgKU0dYL0J4OHFaUHlXTW1XNmRYcTVScFFKQ2paYkQzeXZ4S1dJM3Q1VVpX",
    "YTlCTmR1ZDNLNHIrVXQ5MjFKMUtiLwoxa3JOUFQ5Qm9UMFduT3ArOVp0WkZIMEhuQmV4N1BOdzM2TzczZkpNTEF1d2xmRFB6TW9T",
    "VjlxR3lwM1llMUJJCnplSDdpMUxaTDBRS2FaSzV0SStZTDNYWTI0QTdEWHVGaDZIUHRaQlIzWkVDb0FYZVpsT2Nzd0NPSnBHNzRV",
    "MUwKWUlvREV0TlRaQnRKNUpkZVU1cFFpbGp5WkI2MFZxQTNDcVVRMG1lOG14L0lqeEIzMkJsUnA3a1VzOXMyakVwdwppRkZ3aldJ",
    "REQrU29ObG1xbVdNbWM5SFNjOGRJeTlwdkIyd2kxMG5HNVAwNTlJTlFVMWp4VzlzckUwZWdORENNCnlLVkthMUE3eG03U0hMWEMv",
    "dDI4RFg5N3d1V2czcjlKdTRnT3lFaUFNSmtZbUtnQTFHNEN4SEV3MFhMVkpwZWIKNzUwMlQ1RGpTa1JMQTY2QThmc1lrN1ozd05B",
    "M3NKVXFOL2RaVDFObUdrMlltOE9hTzFoRW40ZW9zZXBXWE1VNgpsYTJoZlIzUzVHM3RCRFB5M0ZGbGUrRm5PL0NseWk5SE9aMUtF",
    "OTlwckJ5RnRCWHdVWXZtbytkL0N6aFBjNTlXClNucGR6VWE3K1AzWlU0YXYvMGFCaCtNZkZXekRXVk01SThUd3NvUUgyRkxjR1FC",
    "dWgrL1d2QncyQVZER3NMbTEKbG1mVnBld09aaWxQSWR0L3dlU09EeFV0VEpIZXJsV0Z6TXM3VU1rMFVCUEphdnppbWFONjVRNWxp",
    "OFJZOXFicQpHM2JTQ1pWMjhLZ3dlTWhRRk1JZUd1YlA4Ymx4S3RNMmR2Ry9ENjNCcmxuWURqVkNpUVpUZG5mRS8vdm5HTXZtCjlz",
    "NEk1NzZqbU9tbCs2WWgzQ2puRDNhQWp0VnBLU3YwVE5vN0V4a2VqN3Zuc2I1c0JJOUNHMDJuR1dHeE5kYlMKTzB0MGl3ZHFyMEVU",
    "ZWVMdkhNNko4WXpIUmJYM0lkWHNYelJBQ1J5VjZLMW5rQnQ0WW0zQ2luTk8wbVBnWFo5egpaenFOSmY0VExCWGFEZXBZUVhxY2V2",
    "ay9KWGN0L01nVC9FL21Ec0d5MlZweWRPRzBoVzRPRGF3ZVdkS1JzR3VnCldTL1NYYjNXc0NvZmIyUVdpTUFTMXZJZEtoVlNETlc2",
    "OG15UXNncm1qU2RWWXFudnljZjdOR2I5SXJpQy9zYSsKTHZYTEVqb1RQbTVLc0ViWWpadVkrRnBDN2hyNE1LTEVZbEh2MXpaRVdN",
    "aXpSczFZV1BCU2d3c3dNOHVIaHQyVgpSa2RzOVROOHlXenBmQkQzcTNYUFZBKy9WMkhvZXphM3NJdDlZMmpRWlB1RjZ0ZzFOdmg3",
    "eVpYVjhyYU9pREVhClVFNTZsWDZsTHZOcHJZb3BXemJrUzdDWHZ5TjVoRklybFprVGliUHNLZW0wWWRJdTlJREVVN1hCVk9ZSCs5",
    "WmcKY1l3enNDWkk1elJjbjRuS1JIdUdCNmJ3K1czVWVmL3NqbFlmNkVyV1ZMdUl6eVV3eVBLRHJaanY0NkJkVDVILwo1MGdRYjhm",
    "Q1Vrb0FZSFBRS05YcDZ6YzMvUXQvcDEwcUFCdEFIc1QxT09LUVVFQWJmRnRMZmJGS3lVdUFCU2hKCkwrSzFZOXRETVlENEE2OFRR",
    "M3c2b203SmhNS0lCenpuS0NLanhIYkthSDJWV2RMUjBBVTdKeWs1NGhPMkJ5Nk8KUzkwakxWSFpNQVlhejdXTzNJYTczak1BaWJR",
    "ZkNhVnFRcWFWUyt1VGVSQ2NLVWROaHovTkI1cmptK1R6ZjBFcgpYZmkrNTJMazdrT2FncmkraU0zUVczUGFlWlFiTDBvVlo0czNm",
    "MGlRbmFkVWNmNHpVbnE4enNZY1hNS29pd01SCkJqMW1PZ3JLK2tJcUdRZ2dwZWpzRXZaUzYwamlRVHhvbDBwcWtqSGs1QzY2VHVM",
    "ZUNXTzF0cHpGVk9wTUozTkgKTG9iM09wU0hxTmx6eDBGWE5RZzMvMHJDd0pKSS9nYkl2MjlGaGRGUThxUVpZM2RGLzVnWEhQTHN4",
    "bVAxQnR3VApoeE1NS0hnL3VVbmg4Rkc0OXcvUitOakVkWXpSNVN3MytSWDFJODhXM240d2RHMXlYNWtlRDlUK3lpdTI5RmZkCjQ2",
    "NXlnTGxIRVJReDhIcTIrRWNlZDJFeHJ1cDRGMnRTb0Q1cFpJNytYMC8zaERJeUR3bkpZNy9sSkdZWElBTU0KQ1hPZllVNExZVEE5",
    "OGZVS041NHRHMlJoQ2E0eG80Uyt5NGNaUFdBaGpjOHZRcmhlNiswYkhsMnpmMkxVM0xDZQpreUs3emZUUDYxSDRsaTkxVkFFVmtK",
    "Z0NuRnpCUjRiVjBUeDlwVS90V01iVEU4Vy9HSmlwYm1BWjNSVWMvaDRCCkhrUXpsdFVlb1BtS05HenRPM05GWDNoV2JScmNiNDdY",
    "aWV4d0lucWNZcnl5TGRUS0lqOEY1YmlrYk01YnV5WlcKdE9oS2dCTVd5M0dCTTQ3K3ZBdTk2V1ZUQW45ckdjcE9RMkNKWjBuODBv",
    "MnA5eUErZ2RxTU1yRGt6RlA3WWE1TQoybHFBd1lqQVFISk10OXRmWWJMWWoreUhGOTd4eUdINWRDQVRxVGlrUlZORE9mMWFoT1dW",
    "TWlyUHF4d05IK3NmClVGSkVDeGhCdHN1V1EveWJadnJDc1JwelRUU2JSbWVDaXgvSHJFRk95YzBwckUyQUN4SE1waWtPcyswYTF6",
    "dzUKL25zTWhwMjZUMXNTVXM4YWZXRVRpZUtTQW1BWGNVSHErOXpKLzRBN0FEdnJsc2FiRU1pTENTdmZXYitBbVo1TgpUam56aWpZ",
    "aWlVWHBOSW1SR2lXQ25EbHBiRzdhVERDMnFGeVNhTEllUVpwanhpdFJWcnFVN0w4eGQyMmMrSHh3Ck51Vm4wMm1FK0FoRFVDN096",
    "cFlFdDQrU1cwbjZNT2tqbmYyNW1qT1BOSUFQcGRUUVBjNk1ZTmZRU29BQlp3d0UKeEZGZCswKzNVS2l4Si8xblVDQlhubU9TSGF2",
    "SlhhZFdYUVExNUpDb1FMOUpZMElHR1dCSGtHaS9ZRFlxZVh2cAplME5SUnVrd0NJb0VIQlp6eUxkV2NoMm4zb3dmMy9FY3NaN2t4",
    "cHNFRXVYS1FIK24vcmttSVVxeEJsYXdIZlFEClRlL1JnRWJNSDN4cXNjTHBqSngrbVpDVEVLQU91NUFMajYzUkdiUEh3ZmxjR09s",
    "eUpHcHVIWHZEQnJ5M3NRYysKMWJ4dEdPYmZmQ3QyVHU0L2Z5Ym4yV09FRlAvazdTRUVHWGUrUW5BTjhjamVTZXlPY3gzMUNuaS84",
    "SmlWdm9neApSaFNVem9WVmRKTlJYcnpmQmptcmhIalVxVG5IekxpbW11cE1sZEZVTlI5SkpFb01yRkRFYk1kSFJFK2tBbVZrCkho",
    "VDFhOXF4MS9HVllEM2kyUFErc2U4b0NIbTl3Nkx3M3d5bXQ3T1ZHY3JIeUU1NEFWTUdIaFY1Q0U4QWpLVDAKSWpPR0c5SzZGTGpZ",
    "UWh0NFd6N3lUM1FTNFN3MlVuanU1cDNnYXg0ZTJSMlM5S0Y1Q3hVK29CdmZRZHhvN1lwMQpJa1kwRnhkcUs2WnRWK1piamhWTlpR",
    "RVJrNlljM3BrM3hKQUtWMlppcnpHTi8wa3RNUnBsR0IvdjVxMDhyM1BGCklrcFhlVFZYKytwRjNJYkUvd2lsNkZhTHl0Sk54cGk3",
    "UG1SVlhXOFU0bG9wNWpnZXBrZjZlY2xzK2FCMlRtMEIKRnRsSHM5dWlHbDk3eENSd1dQNGxpR0RtWnVhaGlrTlJJaVA4alpwSnFL",
    "Ui9VUGJJaGMzaysvbDFDUTNnWWlqZQpmd0xOVjFLeWVpWXpsZFZEaHlWZFJ2Sy8zQmVhV2NNQ1Zrei9yb1laVjBZaDBJUytwTTda",
    "dit3TUkzRWl2Tlk4CjJ6RStPRGZ5Q1creGt4NncwUmNsT2JlOUhZY1d4N1pTZE5HUXBIQmhOZFJ5cFJFd3Q5b2hwOUlpMzFXcm0r",
    "RncKVkVyZE9qdFBMREsvQmt1QVp1cVRJdHRNT05qR3RXcFFDUmRFTmVCMVFNbmxaUW5nRk9TNURJMDhNZ2dFRWl6UApHOVJROTM0",
    "R0dlNUdqcGJIdktNMnNLOXk4cVF6ZngrKzdjUzBZOWQrV0Z1NjV1V2tLUDJGUndud0J6VTRRN0E2CnBqY2NoU0pqbnVzSUxvSjhG",
    "OUxJVG10czk0OXJ6N0VsM0VWUUR4djNyRURoK2cvQVA3TEl5bWdobGM1b2UxMjIKSnFqYm16a0lIVnY1WVRoNHB4cXlYM1ZhU01I",
    "Z0U4OFViUG5yNFErS3Z1dDBqTndlSGoxUGtRYVRnZDcvNjZwawpJT0dYZGVlU3lUb2kvVTJSblBPMWxwaHozVTR4amxUUkZHVk1S",
    "VE5Ec1gzK212bnpsQi9TREx0Znp3WGxrNHU2CndvV3h1eUNmRm9iQ2VqRngyWmFBNVpKdkpvT1h1Tlg2Y0pxdjdCOWlnZFprL1FW",
    "UHNpc0N3SlZXb3c1MXRZeUUKckFtTFltVW41ekxkZkhOeHdsRGhoTEU0cTZJNXdmQVRxSlpNTStrWks1WmQ3NlhVc1FVbzdYUWQr",
    "ZXIzamFFaQphZXVGZVU5aGM5RjdhYzc3b1Y0UEFzQWkxL1JvUXNoaktkNndyMi9abm5aaEdQT0hCcVVkekZXR0RhbjJBZ2ptCjI3",
    "WXNXUlNkWUtmR0NQYUtsQ1ZTdmJ3ZkZKbTZ0T2NmWmVXOUsxN2dJOUNIZmUwVUFrM1A4RnlIT2NvTHpUWUcKTTl6OE9EV2dsUmxG",
    "RTI5cXJ4NDVWTVE3NzRnNytyZVdiTnR0Y3FHT2lRYS9HV2JnSnJZQzdCZnhWRWt1VW9CdQpWYnBqZ2lvbHNRMytMTm5jQUFxdTho",
    "RzFHenlkaXBabXBEU1RnaTFxNGRDN21TUEFjenRyQWw4MmZoTkxZb2hZCnllRmpGN21lWHZTaEw1eUxXWGQ5cGd0MmZyK1FTRjhD",
    "R0pSQjJqcWF2a2I4MHcvQ3lvcHFtZ0UvcGVtNjlRYTgKQURvVDFCYTMrQUFKazBrSFg2emJrN1Jac0c1dHhyVzdiYjNNYWJtL25t",
    "cUpFYnNsSVFvb1pDUS9mUTlYT3RQVgpiQjBTRForZUdvNmpmaFJLckhRWDg4cXlRN1ZGd3hXelJhckVYWXVBTW1OVlNWQ1B4UUh4",
    "MUNUdFc4eVdRMXBqCjd4ejV2NzVYejk4Z1JSM0NnQkRxaXBGNVp3dEQxSFVtcWxzL2JnV2c1YjBUYS9zZzVWMWJNRStxcTRlOG5W",
    "RVgKR0hIU2Mya2JXM2VyU0ZENDRiM3NIckdTeVIycXg5RTV2eUVqbkhuMGRqTlNpVXJjcFRkc0tYa0NZYUtUbkNiTwowMWFFUmdJ",
    "ZTM2Mk5UM3JtQWRnWWVwWWR0VUxXRGJMKzJiWmdCekl5SDhBTXB5VWlkaUdSM2tNY3Fwa21JSStKCjdYcXdUTnd2SXh3VkdNdTBv",
    "TjcwSmNsYWRUdzA4emdzZEx6SGRHTE15cGFPN0RhMC9EeHF2aHVzU0YzZnhqR2YKZlkyQnZ6bWxNRjJTaXQrOHorbDV1WGVqcyto",
    "YlZDQndWNllzU3hkaUhjUCtCdCtWRjlncE4rYnFOcFZ6NzQ4bApJdnA3R1lxT0VxeVNDWGU5djhobjJFWGRvVUY2UmN6SmloMEtp",
    "WFpIUWtHMTJUN1EzZEVkQWFOK3lVcURVZDlRCjQvZ3pKZG02QVdBRGV3WU1QRk5XaTZiNWZvYS8xd29NT3oxUGQ0eU85akpWYlB2",
    "VzMrRGk3U2crUXFmQnpmTUEKQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQndzVUdCMGtkaTRrblVFbGNXeDB3U2ZqaEdJOHdKeUdu",
    "UStJMmZlTwpKYkJZWmQ4dGlOaVBGOSt6N2wyNHQyWHBWMy9NU0xoaE8zTmQ1YWR5N3ViaDA2cWFKeXRoQkE9PQotLS0tLUVORCBQ",
    "UVZBVUxUIERFVEFDSEVEIFNJR05BVFVSRS0tLS0tCg==",
);

const GOLDEN_ENC_PUB_SHA3: &str =
    "b9c2caaa96fac6413e4da453068382147df2c6e7ca4c27a28b939b37f34f5274";
const GOLDEN_SIGN_PUB_SHA3: &str =
    "d236ea42ad72b665e317dc1865d6580e7d0e4e63c8b4985268103fd787aa0962";
const GOLDEN_ENC_KEY_SHA3: &str =
    "97c84cb9349756761cd53038ba4bf945d721c214da56cac62f86f0fe7ea5eed4";
const GOLDEN_SIGN_KEY_SHA3: &str =
    "dde4ba34f492f6c47bb8a0f378faa8cce4df226b098ad1aefa1345a05e752ca2";
const GOLDEN_PQV4_UNS_SHA3: &str =
    "0e6660262fddbd1f16e770a8c961bb80b6571e3e672a9c627a5d4ce28677721c";
const GOLDEN_PQV4_SIG_SHA3: &str =
    "db84ee31dd6770998496fbf2718a0066d0a550d5fe01076e281067f5ab36f185";
const GOLDEN_PQS1_SHA3: &str = "370df5e7f0e359f36b4f6c085d1db65334aaec8aac00c05c62c56399c667318b";

#[test]
fn pqk2_golden_vectors_match_byte_for_byte_both_directions() {
    let (enc_pk, enc_sk) = kem::keygen_from_seed([0x11u8; 32]);
    let (sign_pk, sign_sk) = sign::keygen_from_seed([0x22u8; 64]);
    let pass = "golden-format-passphrase-123";
    let kdf = Argon2Params::default();

    let enc_pub_pem = serialize_encryption_public_key_pem(&enc_pk);
    let sign_pub_pem = serialize_signing_public_key_pem(&sign_pk);
    let enc_key_pem = serialize_encryption_private_key_pem_deterministic(
        &enc_sk,
        Some(pass),
        kdf,
        [0x33u8; 16],
        [0x44u8; 12],
    )
    .expect("enc key pem");
    let sign_key_pem = serialize_signing_private_key_pem_deterministic(
        &sign_sk,
        Some(pass),
        kdf,
        [0x55u8; 16],
        [0x66u8; 12],
    )
    .expect("sign key pem");

    let expected_enc_pub =
        String::from_utf8(BASE64.decode(GOLDEN_ENC_PUB_B64).expect("b64")).expect("utf8");
    let expected_sign_pub =
        String::from_utf8(BASE64.decode(GOLDEN_SIGN_PUB_B64).expect("b64")).expect("utf8");
    let expected_enc_key =
        String::from_utf8(BASE64.decode(GOLDEN_ENC_KEY_B64).expect("b64")).expect("utf8");
    let expected_sign_key =
        String::from_utf8(BASE64.decode(GOLDEN_SIGN_KEY_B64).expect("b64")).expect("utf8");

    assert_eq!(enc_pub_pem, expected_enc_pub);
    assert_eq!(sign_pub_pem, expected_sign_pub);
    assert_eq!(&*enc_key_pem, &expected_enc_key);
    assert_eq!(&*sign_key_pem, &expected_sign_key);

    assert_eq!(
        hex_str(&Sha3_256::digest(expected_enc_pub.as_bytes())),
        GOLDEN_ENC_PUB_SHA3
    );
    assert_eq!(
        hex_str(&Sha3_256::digest(expected_sign_pub.as_bytes())),
        GOLDEN_SIGN_PUB_SHA3
    );
    assert_eq!(
        hex_str(&Sha3_256::digest(expected_enc_key.as_bytes())),
        GOLDEN_ENC_KEY_SHA3
    );
    assert_eq!(
        hex_str(&Sha3_256::digest(expected_sign_key.as_bytes())),
        GOLDEN_SIGN_KEY_SHA3
    );

    // Round-trip deserialize committed golden artifacts
    let parsed_enc_pk = parse_encryption_public_key_pem(&expected_enc_pub).expect("parse enc.pub");
    let parsed_sign_pk = parse_signing_public_key_pem(&expected_sign_pub).expect("parse sign.pub");
    let parsed_enc_sk = parse_encryption_private_key_pem_with(&expected_enc_key, || {
        Ok(Zeroizing::new(pass.to_string()))
    })
    .expect("parse enc.key");
    let parsed_sign_sk = parse_signing_private_key_pem_with(&expected_sign_key, || {
        Ok(Zeroizing::new(pass.to_string()))
    })
    .expect("parse sign.key");

    assert_eq!(parsed_enc_pk.to_bytes(), enc_pk.to_bytes());
    assert_eq!(parsed_sign_pk.to_bytes(), sign_pk.to_bytes());
    assert_eq!(&*parsed_enc_sk.to_zeroizing_bytes(), &[0x11u8; 32]);
    assert_eq!(&*parsed_sign_sk.to_zeroizing_bytes(), &[0x22u8; 64]);
}

#[test]
fn pqv4_golden_vectors_match_byte_for_byte_both_directions() {
    let (enc_pk, enc_sk) = kem::keygen_from_seed([0x11u8; 32]);
    let (sign_pk, sign_sk) = sign::keygen_from_seed([0x22u8; 64]);

    let uns_payload = b"pqvault-v4-golden-payload";
    let mut pqv4_unsigned = Vec::new();
    let mut r_uns = Cursor::new(uns_payload.as_slice());
    seal_stream_deterministic(
        &enc_pk,
        &mut r_uns,
        &mut pqv4_unsigned,
        None,
        4096,
        [0x77u8; 64],
        [0x88u8; 16],
        None,
    )
    .expect("seal unsigned");

    let expected_uns = BASE64.decode(GOLDEN_PQV4_UNS_B64).expect("b64 uns");
    assert_eq!(pqv4_unsigned, expected_uns);
    assert_eq!(
        hex_str(&Sha3_256::digest(&expected_uns)),
        GOLDEN_PQV4_UNS_SHA3
    );

    let dec_uns = open_bytes(&enc_sk, &expected_uns, None).expect("open golden uns");
    assert_eq!(&*dec_uns.plaintext, uns_payload);
    assert_eq!(dec_uns.signature_status, SignatureStatus::Unsigned);

    let sig_payload: Vec<u8> = (0..5000usize)
        .map(|i| ((i * 19 + 5) & 0xFF) as u8)
        .collect();
    let mut pqv4_signed = Vec::new();
    let mut r_sig = Cursor::new(sig_payload.as_slice());
    seal_stream_deterministic(
        &enc_pk,
        &mut r_sig,
        &mut pqv4_signed,
        Some(&sign_sk),
        4096,
        [0x99u8; 64],
        [0xAAu8; 16],
        Some([0xBBu8; 32]),
    )
    .expect("seal signed");

    let expected_sig = BASE64.decode(GOLDEN_PQV4_SIG_B64).expect("b64 sig");
    assert_eq!(pqv4_signed, expected_sig);
    assert_eq!(
        hex_str(&Sha3_256::digest(&expected_sig)),
        GOLDEN_PQV4_SIG_SHA3
    );

    let dec_sig = open_bytes(&enc_sk, &expected_sig, Some(&sign_pk)).expect("open golden signed");
    assert_eq!(&*dec_sig.plaintext, &sig_payload);
    assert_eq!(dec_sig.signature_status, SignatureStatus::Verified);
}

#[test]
fn pqs1_golden_vector_matches_byte_for_byte_both_directions() {
    let (sign_pk, sign_sk) = sign::keygen_from_seed([0x22u8; 64]);
    let payload = b"pqvault-v4-golden-payload";
    let comment = "golden-vector-v0.4.0";

    let mut r = Cursor::new(payload.as_slice());
    let (_, pqs1_pem) = sign_stream_deterministic(&sign_sk, &mut r, Some(comment), [0xCCu8; 32])
        .expect("pqs1 deterministic");

    let expected_pem =
        String::from_utf8(BASE64.decode(GOLDEN_PQS1_B64).expect("b64 pqs1")).expect("utf8");
    assert_eq!(pqs1_pem, expected_pem);
    assert_eq!(
        hex_str(&Sha3_256::digest(expected_pem.as_bytes())),
        GOLDEN_PQS1_SHA3
    );

    let parsed = parse_detached_signature_pem(&expected_pem).expect("parse pqs1");
    assert_eq!(parsed.signer_fingerprint, sign_pk.fingerprint_bytes());
    assert_eq!(parsed.comment, comment);

    let mut vr = Cursor::new(payload.as_slice());
    let verified = verify_stream(&sign_pk, &mut vr, &expected_pem).expect("verify pqs1");
    assert_eq!(verified.comment.as_deref(), Some(comment));
    assert_eq!(verified.signer_fingerprint, sign_pk.fingerprint());
}
