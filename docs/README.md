# Kakehashi documentation

| Document                             | Subject                                                       |
| ------------------------------------ | ------------------------------------------------------------- |
| [Architecture](architecture.md)      | Crates, pipeline, bottle, TLS, hypercall, threads, invariants |
| [Clean-room method](legal-method.md) | Source rules, oracle testing, honesty levels (proposal)       |

User recipes: root [`README.md`](../README.md).

## Multi-thread gate

```bash
./tools/oracle/replay-docker.sh tlv
./tools/oracle/replay-docker.sh sigmisc
```

Expect `ok: … matches the macOS golden under kh`.
