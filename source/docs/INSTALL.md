# Installation and validation

## 1. Verify an unmodified checkout

Use a dedicated Ubuntu test VM, Python 3.12 and Bash. Work from the directory containing Makefile. Use a fresh location separate from any installed SemiSecure instance. The runtime uses fixed names and ports that can collide with another lab.

```bash
python3.12 -B tools/check_source.py
```

The check parses sources and compares templates with the unreviewed case manifest. It is intended for a fresh tree. Minting can change the template bytes.

## 2. Prepare a test environment

Use x86_64 Ubuntu with CPython 3.12, its venv package, GNU Make, Bubblewrap and Node.js. The tests need user namespaces. Keep isolation enabled. Use a clean VM with space for the virtual environment and downloaded wheels. The lock files are platform-specific.

Run in Bash from the source root. Each command must succeed before continuing.

~~~bash
python3.12 -m venv venv
source venv/bin/activate
wheels=$(mktemp -d)
grep '^torch==' requirements.lock > "$wheels/torch.txt"
python -m pip --isolated download --no-cache-dir --no-deps --require-hashes --only-binary=:all: --index-url https://download.pytorch.org/whl/cpu -r "$wheels/torch.txt" -d "$wheels"
python -m pip --isolated download --no-cache-dir --require-hashes --only-binary=:all: --find-links="$wheels" -r requirements-test.txt -d "$wheels"
python -m pip --isolated install --no-compile --no-index --find-links="$wheels" --require-hashes --only-binary=:all: -r requirements-test.txt
make test-release
~~~

Keep the wheels outside the checkout. The install step works offline once the downloads finish. For runtime only use requirements.lock in both steps instead of requirements-test.txt. The unpinned inputs in requirements.txt and requirements-dev.txt are for dependency maintenance. Run from the checkout because the application needs relative configuration and template paths.

The release target checks source, dependencies, JavaScript and selected tests in a disposable network namespace. Use it before configuring local credentials. The broader development suite needs additional private fixtures or infrastructure. This check does not start services or establish deployment readiness.

## 3. Prepare an optional model-training lab

The release carries training code, not trusted weights. Training is optional, CPU and storage intensive, and creates local files. In a dedicated training copy with the environment activated, review these commands before running them.

```bash
export PYTHONPATH="$PWD"
mkdir -p data/training models/manifests models/tensorflow models/pytorch models/sklearn models/registry
python scripts/ai/generate_synthetic_dataset.py --output data/training/semiconductor_ai.npz --samples 5000 --seed 42
bash scripts/ai/train_all.sh
```

These parameters illustrate a new experiment. They do not reproduce the archived evaluation. Review the generated normalizer, feature ordering, splits, evaluation and model digests. Admit only artifacts you generated and verified. Complete registry and trust configuration before enabling inference. Treat serialized Python objects as executable inputs.

## 4. Build the backend from source

Use Docker Engine with Compose v2 supporting optional env-file syntax. The Dockerfile checks Yosys 0.52 and Verilator 5.032. A version mismatch stops the build. The build requires package and image downloads. Prepare a local .env only in the dedicated lab.

```bash
umask 077
cp -n .env.example .env
chmod 600 .env
docker compose config --quiet
docker compose build semisecure
```

The source Compose files use semisecure:source-local. The override forbids an automatic fallback pull. Building is separate from running. The image needs the locally verified models in the expected model paths for inference. The build context excludes private runtime state. Rebuild after model provisioning. No image or pre-provisioned VM is distributed.

## 5. Provision a lab before live use

- Supply fresh development-only PUF and OpenTitan credentials in the formats accepted by the adapters. Keep the Ethereum signer in the local secret environment. No public signer is supplied.
- Provide a Fabric network, trusted peer TLS roots, application MSP, channel and matching chaincode. The Compose example expects an external fabric_test network and read-only identity and tool mounts. Verify every source mount before startup. Native paths can be overridden through the SEMISURE_FABRIC_* variables in app/config_loader.py.
- Provision a separate Anvil chain and verified HashAnchor deployment. Check the chain ID, deployed code, ABI and metadata. Configure blockchain.ethereum.contract_address in a private copy of configs/application/blockchain.json. An empty address is deliberate.
- Use local data, runtime and evidence directories writable only by the intended service identity. Do not copy a previous operator's credentials, scan history or ledger volumes.
- Native operation additionally expects the semisecure-backend systemd service and owned persistent ledger runtime. The VM control targets check an existing deployment. They do not bootstrap it.

See [Operations](OPERATIONS.md) for checks. A service reporting unavailable dependencies on an unprovisioned checkout is expected.

