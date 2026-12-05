"""Barreiras de arquivo e rede do worker PE em Linux x86-64 (TA-14).

O worker se restringe antes de ler a amostra, sem privilégios e sem volta:

- Landlock sem nenhuma regra: o kernel nega abrir, listar, criar e executar
  qualquer arquivo. Metadados (``stat``) continuam visíveis.
- seccomp: nega criação e uso de sockets (toda a rede, inclusive UDP, que o
  Landlock não cobre), ``io_uring``, ``execve`` e acesso a outros processos.

Descritores já abertos (stdin, stdout e stderr) continuam funcionando.
Usa apenas a biblioteca padrão, pois é copiado para o diretório isolado.
"""

from __future__ import annotations

import ctypes
import os
import sys

_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_CREATE_RULESET_VERSION = 1

_PR_SET_SECCOMP = 22
_PR_SET_NO_NEW_PRIVS = 38
_SECCOMP_MODE_FILTER = 2
_SECCOMP_RET_KILL_PROCESS = 0x80000000
_SECCOMP_RET_ERRNO_EPERM = 0x00050001
_SECCOMP_RET_ALLOW = 0x7FFF0000
_AUDIT_ARCH_X86_64 = 0xC000003E
_X32_SYSCALL_BIT = 0x40000000

# Instruções BPF clássicas usadas pelo filtro.
_BPF_LOAD_WORD = 0x20
_BPF_JUMP_EQUAL = 0x15
_BPF_JUMP_GREATER_EQUAL = 0x35
_BPF_RETURN = 0x06

# Números de syscall do x86-64.
_DENIED_SYSCALLS = (
    41,  # socket
    42,  # connect
    43,  # accept
    44,  # sendto
    46,  # sendmsg
    49,  # bind
    50,  # listen
    53,  # socketpair
    59,  # execve
    101,  # ptrace
    288,  # accept4
    307,  # sendmmsg
    310,  # process_vm_readv
    311,  # process_vm_writev
    322,  # execveat
    425,  # io_uring_setup
    438,  # pidfd_getfd
)


class SandboxUnavailable(RuntimeError):
    """O ambiente não consegue impor as barreiras exigidas."""


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _SockFilter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_uint16), ("filter", ctypes.POINTER(_SockFilter))]


def _deny_filesystem(libc: ctypes.CDLL) -> int:
    """Aplica um domínio Landlock sem regras e devolve a versão da ABI do kernel."""
    abi = libc.syscall(
        ctypes.c_long(_SYS_LANDLOCK_CREATE_RULESET),
        None,
        ctypes.c_size_t(0),
        ctypes.c_uint32(_LANDLOCK_CREATE_RULESET_VERSION),
    )
    if abi < 1:
        raise SandboxUnavailable("Landlock não está disponível neste kernel.")

    # Direitos de arquivo: 13 na ABI 1; REFER (2), TRUNCATE (3) e IOCTL_DEV (5) depois.
    bits = 13 + (abi >= 2) + (abi >= 3) + (abi >= 5)
    attr = _RulesetAttr(handled_access_fs=(1 << bits) - 1)
    ruleset_fd = libc.syscall(
        ctypes.c_long(_SYS_LANDLOCK_CREATE_RULESET),
        ctypes.byref(attr),
        ctypes.c_size_t(ctypes.sizeof(attr)),
        ctypes.c_uint32(0),
    )
    if ruleset_fd < 0:
        raise SandboxUnavailable("Falha ao criar o conjunto de regras Landlock.")
    try:
        if (
            libc.syscall(
                ctypes.c_long(_SYS_LANDLOCK_RESTRICT_SELF),
                ctypes.c_int(ruleset_fd),
                ctypes.c_uint32(0),
            )
            != 0
        ):
            raise SandboxUnavailable("Falha ao aplicar o domínio Landlock.")
    finally:
        os.close(ruleset_fd)
    return int(abi)


def _deny_syscalls(libc: ctypes.CDLL) -> None:
    program = [
        _SockFilter(_BPF_LOAD_WORD, 0, 0, 4),  # seccomp_data.arch
        _SockFilter(_BPF_JUMP_EQUAL, 1, 0, _AUDIT_ARCH_X86_64),
        _SockFilter(_BPF_RETURN, 0, 0, _SECCOMP_RET_KILL_PROCESS),
        _SockFilter(_BPF_LOAD_WORD, 0, 0, 0),  # seccomp_data.nr
        _SockFilter(_BPF_JUMP_GREATER_EQUAL, 0, 1, _X32_SYSCALL_BIT),
        _SockFilter(_BPF_RETURN, 0, 0, _SECCOMP_RET_KILL_PROCESS),
    ]
    for number in _DENIED_SYSCALLS:
        program.append(_SockFilter(_BPF_JUMP_EQUAL, 0, 1, number))
        program.append(_SockFilter(_BPF_RETURN, 0, 0, _SECCOMP_RET_ERRNO_EPERM))
    program.append(_SockFilter(_BPF_RETURN, 0, 0, _SECCOMP_RET_ALLOW))

    filters = (_SockFilter * len(program))(*program)
    fprog = _SockFprog(len(program), filters)
    if (
        libc.prctl(
            _PR_SET_SECCOMP,
            ctypes.c_ulong(_SECCOMP_MODE_FILTER),
            ctypes.byref(fprog),
            ctypes.c_ulong(0),
            ctypes.c_ulong(0),
        )
        != 0
    ):
        raise SandboxUnavailable("Falha ao instalar o filtro seccomp.")


def apply_sandbox() -> dict[str, object]:
    """Restringe o processo atual; levanta ``SandboxUnavailable`` se não for possível."""
    if sys.platform != "linux" or os.uname().machine != "x86_64":
        raise SandboxUnavailable("O isolamento exige Linux x86-64.")

    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    zero = ctypes.c_ulong(0)
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, ctypes.c_ulong(1), zero, zero, zero) != 0:
        raise SandboxUnavailable("Falha ao ativar PR_SET_NO_NEW_PRIVS.")

    abi = _deny_filesystem(libc)
    _deny_syscalls(libc)
    return {"filesystem": "landlock", "landlock_abi": abi, "network": "seccomp"}
