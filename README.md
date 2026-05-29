# openssl-wrapper

cdk-analyzer **tool1** 분석 대상. OpenSSL EVP를 호출하면서 그 아래로 libp11(PKCS#11 wrapper)을 거쳐 softHSM2 토큰까지 가는 wrapper.

```
wrapper/crypto_wrapper.c   ← 분석 대상
  ↓ EVP_DigestSign* / RAND_bytes / OPENSSL_cleanse
  ↓ PKCS11_*
third_party/libp11/        ← link-time 의존
  ↓
softHSM2 토큰
```

## 돌려보기

```bash
sudo apt install -y softhsm2 libengine-pkcs11-openssl libssl-dev opensc
bash scripts/init-softhsm.sh

# cdk-analyzer 디렉터리에서
python3 -m tool1 /path/to/openssl-wrapper
```

기대 결과: PASS 8 / FAIL 6 / SKIP 3.

## 디렉터리

- `wrapper/` — 분석 대상 코드
- `tests/t1-07-concurrent.c`, `t1-09-consttime.c`, `t1-11-memcheck.c` — tool1 동적 driver
- `scripts/init-softhsm.sh` — softHSM2 토큰 init
- `third_party/libp11/` — libp11 0.4.12 vendored, LGPL-2.1+
- `.cdk-build.json` — driver 빌드/실행 옵션
