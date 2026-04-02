"""
Verify Groth16 proofs using the snarkjs CLI (BN254 / alt_bn128 as produced by circom).

This performs real cryptographic verification (pairing check), not HTTP header tweaks.
Requires: npm install -g snarkjs (or set ZK_SNARKJS_BIN to the binary path).
"""
from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path


def verify_groth16(
    *,
    snarkjs_bin: str,
    vk_path: Path,
    proof: dict,
    public_signals: list,
    timeout_sec: float = 15.0,
) -> tuple[bool, str]:
    """
    Run `snarkjs groth16 verify <vk> <public.json> <proof.json>`.

    Returns (valid, detail_message).
    """
    vk_path = vk_path.resolve()
    if not vk_path.is_file():
        return False, "verification key file not found"

    with tempfile.TemporaryDirectory(prefix="ahmia_zk_") as tmp:
        tdir = Path(tmp)
        proof_path = tdir / "proof.json"
        public_path = tdir / "public.json"
        proof_path.write_text(json.dumps(proof), encoding="utf-8")
        public_path.write_text(json.dumps(public_signals), encoding="utf-8")

        cmd = [
            snarkjs_bin,
            "groth16",
            "verify",
            str(vk_path),
            str(public_path),
            str(proof_path),
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
        except FileNotFoundError:
            return False, f"snarkjs not found ({snarkjs_bin})"
        except subprocess.TimeoutExpired:
            return False, "verifier subprocess timed out"

        out = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode == 0 and "OK" in out:
            return True, "OK"
        tail = out.strip()[-500:] if out.strip() else f"exit {proc.returncode}"
        return False, tail
