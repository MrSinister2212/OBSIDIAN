"""Utilities for serializing Qiskit QuantumCircuits for web visualization and OpenQASM export."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional

from qiskit import QuantumCircuit, qasm2


def _format_param(p: Any) -> str:
    """Format gate parameters cleanly (recognizing common multiples of pi)."""
    try:
        val = float(p)
    except (TypeError, ValueError):
        return str(p)

    if abs(val) < 1e-9:
        return "0"
    ratio = val / math.pi
    for denom in (1, 2, 4, 8, 16, 32, 64, 128, 256):
        numer = round(ratio * denom)
        if numer != 0 and abs(ratio - numer / denom) < 1e-5:
            sign = "-" if numer < 0 else ""
            an = abs(numer)
            if denom == 1:
                return f"{sign}π" if an == 1 else f"{sign}{an}π"
            if an == 1:
                return f"{sign}π/{denom}"
            return f"{sign}{an}π/{denom}"
    return f"{val:.3f}"


def _categorize_gate(name: str, num_qubits: int) -> str:
    lname = name.lower()
    if lname == "barrier":
        return "barrier"
    if lname == "measure":
        return "measure"
    if lname == "reset":
        return "reset"
    if lname in ("cx", "cy", "cz", "ch", "cp", "crx", "cry", "crz", "swap", "cswap"):
        return "control"
    if lname in ("ccx", "mcx", "mcx_gray", "mcz", "toffoli"):
        return "multi"
    if lname.startswith("unitary") or lname.startswith("c-") or lname.startswith("c_") or num_qubits > 2:
        return "unitary"
    return "single"


def _build_qasm_safe(qc: QuantumCircuit) -> str:
    """Export OpenQASM 2.0 safely, using opaque declarations for multi-qubit custom unitaries."""
    has_large_custom = any(
        (inst.operation.name == "unitary" or len(inst.qubits) > 3)
        and not inst.operation.name.startswith("save_")
        and inst.operation.name not in ("barrier",)
        for inst in qc.data
    )
    if not has_large_custom:
        try:
            # Remove Aer-only snapshot/save instructions before QASM export
            clean = QuantumCircuit(*qc.qregs, *qc.cregs, name=qc.name)
            for inst in qc.data:
                if inst.operation.name.startswith("save_"):
                    continue
                clean.append(inst.operation, inst.qubits, inst.clbits)
            return qasm2.dumps(clean)
        except Exception:
            pass
    if True:
        # Construct clean OpenQASM 2.0 representation with opaque declarations for custom/multi-qubit gates
        lines = ["OPENQASM 2.0;", 'include "qelib1.inc";']
        opaque_declared = set()
        standard = {
            "id", "u", "u1", "u2", "u3", "x", "y", "z", "h", "s", "sdg", "t", "tdg",
            "rx", "ry", "rz", "p", "sx", "sxdg", "cx", "cy", "cz", "ch", "cp",
            "crx", "cry", "crz", "swap", "ccx", "cswap", "measure", "reset", "barrier",
        }
        q_map = {q: i for i, q in enumerate(qc.qubits)}
        c_map = {c: i for i, c in enumerate(qc.clbits)}

        for qreg in qc.qregs:
            lines.append(f"qreg {qreg.name}[{len(qreg)}];")
        for creg in qc.cregs:
            lines.append(f"creg {creg.name}[{len(creg)}];")

        # Map each qubit/clbit to register[idx]
        q_names: Dict[int, str] = {}
        for qreg in qc.qregs:
            for idx, q in enumerate(qreg):
                q_names[q_map[q]] = f"{qreg.name}[{idx}]"
        c_names: Dict[int, str] = {}
        for creg in qc.cregs:
            for idx, c in enumerate(creg):
                c_names[c_map[c]] = f"{creg.name}[{idx}]"

        body = []
        for inst in qc.data:
            op = inst.operation
            name = op.name
            if name.startswith("save_"):
                continue
            safe_name = (op.label or name).lower()
            safe_name = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in safe_name)
            if safe_name and safe_name[0].isdigit():
                safe_name = "g_" + safe_name

            q_args = ", ".join(q_names[q_map[q]] for q in inst.qubits)
            c_args = ", ".join(c_names[c_map[c]] for c in inst.clbits)

            if name == "measure":
                body.append(f"measure {q_args} -> {c_args};")
            elif name == "barrier":
                body.append(f"barrier {q_args};" if q_args else "barrier;")
            elif name == "reset":
                body.append(f"reset {q_args};")
            elif name in standard:
                if op.params:
                    p_str = ", ".join(f"{float(p):.6f}" for p in op.params)
                    body.append(f"{name}({p_str}) {q_args};")
                else:
                    body.append(f"{name} {q_args};")
            else:
                if safe_name not in opaque_declared:
                    opaque_declared.add(safe_name)
                    arg_list = ", ".join(f"q{i}" for i in range(len(inst.qubits)))
                    lines.append(f"opaque {safe_name} {arg_list};")
                body.append(f"{safe_name} {q_args};")

        lines.extend(body)
        return "\n".join(lines)


def serialize_circuit(
    qc: QuantumCircuit,
    name: Optional[str] = None,
    max_steps: int = 85,
    note: Optional[str] = None,
    full_stats_circuit: Optional[QuantumCircuit] = None,
) -> Dict[str, Any]:
    """Convert a Qiskit QuantumCircuit into structured JSON for interactive SVG rendering."""
    # Build human-readable qubit labels from register names
    q_map = {q: i for i, q in enumerate(qc.qubits)}
    c_map = {c: i for i, c in enumerate(qc.clbits)}
    qubit_labels = [f"q[{i}]" for i in range(qc.num_qubits)]
    for qreg in qc.qregs:
        for idx, q in enumerate(qreg):
            qubit_labels[q_map[q]] = f"{qreg.name}[{idx}]"

    # Compute clean column steps (ASAP scheduling respecting multi-qubit spans & barriers)
    next_col = [0] * qc.num_qubits
    gates: List[Dict[str, Any]] = []
    truncated = False
    visible_gate_count = 0

    for inst in qc.data:
        op = inst.operation
        op_name = op.name
        if op_name.startswith("save_"):
            continue

        q_indices = [q_map[q] for q in inst.qubits]
        c_indices = [c_map[c] for c in inst.clbits]

        if not q_indices:
            continue

        if op_name == "barrier":
            col = max(next_col[q] for q in q_indices)
            span_qubits = q_indices
        else:
            q_min, q_max = min(q_indices), max(q_indices)
            span_qubits = list(range(q_min, q_max + 1))
            col = max(next_col[q] for q in span_qubits)

        if col >= max_steps:
            truncated = True
            continue

        for q in span_qubits:
            next_col[q] = col + 1

        label = op.label if getattr(op, "label", None) else op_name.upper()
        if op_name == "measure":
            label = "M"
        elif op_name == "barrier":
            label = "|"
        elif op_name == "reset":
            label = "|0⟩"
        elif op_name == "cx":
            label = "CNOT"
        elif op_name == "ccx":
            label = "CCX"
        elif op_name in ("mcx", "mcx_gray"):
            label = "MCX"

        params = [_format_param(p) for p in op.params] if op.params else []
        category = _categorize_gate(op_name, len(q_indices))

        if op_name not in ("barrier",):
            visible_gate_count += 1

        gates.append(
            {
                "step": col,
                "name": op_name,
                "label": label,
                "qubits": q_indices,
                "clbits": c_indices,
                "params": params,
                "category": category,
            }
        )

    stats_qc = full_stats_circuit if full_stats_circuit is not None else qc
    # Compute clean stats excluding save_ instructions
    ops_count = {
        k: v for k, v in stats_qc.count_ops().items() if not k.startswith("save_") and k != "barrier"
    }
    total_gate_count = int(sum(ops_count.values()))

    # ASCII drawing (strip save_ instructions for clean text render)
    draw_qc = QuantumCircuit(*qc.qregs, *qc.cregs, name=qc.name)
    for inst in qc.data:
        if inst.operation.name.startswith("save_"):
            continue
        draw_qc.append(inst.operation, inst.qubits, inst.clbits)

    try:
        ascii_diagram = str(draw_qc.draw(output="text", fold=120))
    except Exception:
        ascii_diagram = "(ASCII diagram unavailable for this circuit)"

    return {
        "name": name or qc.name or "QuantumCircuit",
        "num_qubits": stats_qc.num_qubits,
        "num_clbits": stats_qc.num_clbits,
        "depth": int(stats_qc.depth()),
        "gate_count": total_gate_count,
        "qubit_labels": qubit_labels,
        "gates": gates,
        "ascii_diagram": ascii_diagram,
        "qasm": _build_qasm_safe(qc),
        "truncated": truncated,
        "note": note,
    }
