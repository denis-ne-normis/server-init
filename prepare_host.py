#!/usr/bin/env python3
"""Prepare a dedicated Ubuntu VPS for install.sh. Default operation is an inventory."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile

DOCKER = {"docker.io", "docker-ce", "docker-ce-cli", "docker-ce-rootless-extras", "docker-buildx",
          "docker-buildx-plugin", "docker-compose", "docker-compose-v2", "docker-compose-plugin",
          "docker-scan-plugin", "moby-engine", "moby-cli", "moby-buildx", "moby-compose"}
RUNTIME = {"containerd", "containerd.io", "runc", "moby-containerd", "moby-runc"}
DATA = (Path("/var/lib/docker"), Path("/etc/docker"))
CONTAINERD = (Path("/var/lib/containerd"), Path("/etc/containerd"))
SNAP_DATA = Path("/var/snap/docker")
MANAGERS = ("firewalld.service", "ufw.service", "netfilter-persistent.service", "nftables.service")
WEB = ("nginx.service", "apache2.service")
SAVED_RULES = (Path("/etc/nftables.conf"), Path("/etc/iptables/rules.v4"), Path("/etc/iptables/rules.v6"))


def run(*args, data=None):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, text=True, check=True).stdout


def active(unit):
    return subprocess.run(["systemctl", "is-active", "--quiet", unit]).returncode == 0


def installed_units(units):
    found = []
    for unit in units:
        result = subprocess.run(["systemctl", "show", "-p", "LoadState", "--value", unit], capture_output=True, text=True)
        state = result.stdout.strip()
        if state in {"not-found", "masked"}:
            continue
        result.check_returncode()
        if state != "loaded":
            raise ValueError(f"Не удалось проверить {unit}: {state}")
        found.append(unit)
    return found


def check_host():
    if os.geteuid() or platform.machine() != "x86_64" or not Path("/run/systemd/system").is_dir():
        raise ValueError("Нужна Ubuntu 22.04/24.04 amd64 с systemd и запуск через sudo.")
    info = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
    if info.get("ID", "").strip('"') != "ubuntu" or info.get("VERSION_ID", "").strip('"') not in {"22.04", "24.04"}:
        raise ValueError("Поддерживается Ubuntu 22.04/24.04.")
    for path in ("/etc/pve", "/root/vpn-setup", "/etc/x-ui/x-ui.db", "/etc/amnezia/amneziawg/awg0.conf",
                 "/etc/kubernetes", "/var/lib/kubelet", "/var/lib/rancher/k3s"):
        if os.path.lexists(path):
            raise ValueError(f"Обнаружен {path}. Очистка предназначена для нового выделенного VPN-сервера.")
    for service in ("kubelet", "k3s", "podman", "snap.microk8s.daemon-kubelite"):
        if active(service):
            raise ValueError(f"Работает {service}. Требуется отдельно разобрать эту установку.")
    for proc in Path("/proc").glob("[0-9]*/comm"):
        try:
            name = proc.read_text().strip()
            if name == "conmon":
                raise ValueError("Обнаружены работающие контейнеры Podman/CRI-O. Требуется отдельное обслуживание.")
            if name == "dockerd" and proc.stat().st_uid != 0:
                raise ValueError("Обнаружен пользовательский (rootless) Docker. Автоматическая очистка остановлена.")
        except (FileNotFoundError, ProcessLookupError):
            pass


def check_paths(paths, check_mounts=True):
    mounts = []
    if check_mounts:
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            mounts.append(Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), line.split()[4])))
    for path in paths:
        if path.resolve() != path:
            raise ValueError(f"Символьная ссылка в пути {path}. Проверьте хранилище вручную.")
        if any(m == path or path in m.parents for m in mounts):
            raise ValueError(f"В {path} осталась точка монтирования. Данные на ней требуют отдельной проверки.")


def purge_plan(packages):
    if not packages:
        return
    listing = run("apt-get", "-s", "purge", *packages)
    removing = {line.split()[1].split(":")[0] for line in listing.splitlines() if line.startswith(("Remv ", "Purg "))}
    extra = removing - set(packages)
    if extra:
        raise ValueError("APT также хочет удалить посторонние пакеты: " + ", ".join(sorted(extra)))


def legacy_rules():
    rules = {}
    for tool, proc in (("iptables-legacy", "ip_tables_names"), ("ip6tables-legacy", "ip6_tables_names")):
        if shutil.which(tool + "-save"):
            rules[tool] = run(tool + "-save")
        elif Path("/proc/net", proc).exists() and Path("/proc/net", proc).read_text().strip():
            raise ValueError(f"Для проверки старых правил нужен {tool}-save (пакет iptables).")
    return rules


def empty_legacy(text):
    # iptables-restore replaces each table atomically, including its policies.
    result = []
    for line in text.splitlines():
        if line.startswith("*") or line == "COMMIT":
            result.append(line)
        elif line.startswith(":") and line.split()[1] != "-":
            result.append(line.split()[0] + " ACCEPT [0:0]")
    return "\n".join(result) + "\n"


def verify_containerd():
    namespaces = set(run("ctr", "--address", "/run/containerd/containerd.sock", "namespaces", "ls", "-q").split())
    foreign = namespaces - {"moby", "plugins.moby"}
    if foreign:
        raise ValueError("Обнаружено стороннее хранилище containerd: " + ", ".join(sorted(foreign)))


def inventory():
    listing = run("dpkg-query", "-W", "-f=${Package} ${db:Status-Status}\\n")
    installed = {name for name, status in (row.split() for row in listing.splitlines())
                 if status in {"installed", "config-files", "unpacked", "half-configured"}}
    snap = Path("/snap/docker/current").exists()
    engine = bool(installed & {"docker.io", "docker-ce", "moby-engine"}) or DATA[0].exists()
    packages = sorted(installed & (DOCKER | (RUNTIME if engine else set())))
    paths = [p for p in DATA + (CONTAINERD if engine else ()) if p.exists() or p.is_symlink()]
    if snap and engine and active("docker.service") and active("snap.docker.dockerd.service"):
        raise ValueError("Одновременно запущены Docker из APT и Snap. Разберите хранилища отдельно.")
    if engine and active("containerd.service"):
        verify_containerd()
    units = installed_units(("podman.socket", "docker.socket", "docker.service") + (("containerd.service",) if engine else ()))
    if active("docker.service") and not installed & DOCKER:
        raise ValueError("Активный Docker установлен вне APT/Snap. Проверьте его службу и пути вручную.")
    if snap:
        snap_config = json.loads(run("snap", "get", "-d", "docker"))
        snap_root = snap_config.get("data-root", "")
        if snap_root and snap_root not in {str(SNAP_DATA / "common/var-lib-docker"), "$SNAP_COMMON/var-lib-docker"}:
            raise ValueError(f"Нестандартное хранилище Docker Snap {snap_root}. Разберите этот каталог отдельно.")
        paths.append(SNAP_DATA)
    check_paths(paths, check_mounts=False)
    for config in (Path("/etc/docker/daemon.json"), SNAP_DATA / "current/config/daemon.json"):
        if config.is_file():
            root = json.loads(config.read_text()).get("data-root")
            if root and Path(root) not in (DATA[0], SNAP_DATA / "common/var-lib-docker"):
                raise ValueError(f"Нестандартный Docker data-root {root}. Разберите этот каталог отдельно.")
    clients = []
    binary = "/snap/bin/docker" if active("snap.docker.dockerd.service") else "docker"
    docker = [binary, "--host", "unix:///var/run/docker.sock"]
    if active("docker.service") or active("snap.docker.dockerd.service"):
        root = run(*docker, "info", "--format", "{{.DockerRootDir}}").strip()
        if root not in (str(DATA[0]), str(SNAP_DATA / "common/var-lib-docker")):
            raise ValueError(f"Нестандартное хранилище Docker {root}. Очистка остановлена.")
        if run(*docker, "info", "--format", "{{.Swarm.LocalNodeState}}").strip() != "inactive":
            raise ValueError("Docker входит в Swarm. Требуется отдельное обслуживание кластера.")
        clients = run(*docker, "ps", "-a", "--format", "{{.ID}} {{.Names}}").splitlines()
    purge_plan(packages)
    return packages, paths, snap, units, docker, clients


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="очистить после показа плана и подтверждения имени сервера")
    args = parser.parse_args()
    os.umask(0o077)
    os.environ.update(LC_ALL="C", DEBIAN_FRONTEND="noninteractive")
    for key in list(os.environ):
        if key.startswith("DOCKER_"):
            del os.environ[key]
    check_host()
    with open("/run/server-init.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        prepare(args.apply)


def prepare(apply):
    packages, paths, snap, units, docker, containers = inventory()
    managers = installed_units(MANAGERS)
    sites = [u for u in installed_units(WEB) if active(u) or
             subprocess.run(["systemctl", "is-enabled", "--quiet", u]).returncode == 0]
    legacy = legacy_rules()
    nft = run("nft", "list", "ruleset") if shutil.which("nft") else None
    host = socket.gethostname()
    print(f"Подготовка выделенного VPS {host}")
    print("Пакеты для удаления:", ", ".join(packages) or "нет", "(+ snap docker)" if snap else "")
    print("Контейнеры локального Docker:", ", ".join(containers) or "нет работающего движка или контейнеров")
    print("Каталоги для удаления со всеми образами и локальными томами:", ", ".join(map(str, paths)) or "нет")
    print("Службы для остановки и отключения:", ", ".join(units + managers + sites) or "нет")
    print("Таблицы nftables:", ", ".join(l for l in (nft or "").splitlines() if l.startswith("table ")) or
          ("nft будет установлен для проверки" if nft is None else "нет"))
    for tool, rules in legacy.items():
        print(f"{tool}: правил {sum(line.startswith('-A ') for line in rules.splitlines())}")
    print("Старые правила и политики локального файрвола будут сброшены. Слушающие порты могут стать доступны извне.")
    print("Данные томов будут потеряны. Сделайте снимок у провайдера, если они нужны. "
          "Для SSH через DNAT/VPN используйте консоль провайдера.")
    inspect_stopped_runtime = CONTAINERD[0] in paths and any(CONTAINERD[0].iterdir()) and not active("containerd.service")
    if inspect_stopped_runtime:
        if "containerd.service" not in units:
            raise ValueError("Заполненное хранилище containerd без штатной службы. Проверьте его отдельно.")
        print("Для проверки принадлежности данных Docker будет кратковременно запущен containerd.")
    if not apply:
        print("Для выполнения: sudo python3 prepare_host.py --apply")
        return
    if input(f"Введите имя сервера {host} для удаления: ") != host:
        raise ValueError("Имя не совпало. Очистка отменена.")
    check_host()
    if inventory() != (packages, paths, snap, units, docker, containers):
        raise ValueError("Состав Docker изменился после показа плана. Запустите подготовку повторно.")
    if inspect_stopped_runtime:
        run("systemctl", "start", "containerd.service")
        try:
            verify_containerd()
        finally:
            run("systemctl", "stop", "containerd.service")
    if nft is None:
        run("apt-get", "update")
        run("apt-get", "--no-remove", "install", "-y", "nftables")
        managers = installed_units(MANAGERS)
    backup = Path(tempfile.mkdtemp(prefix="server-init-firewall-", dir="/root"))
    (backup / "live.nft").write_text("flush ruleset\n" + run("nft", "list", "ruleset"))
    for tool, rules in legacy_rules().items():
        (backup / (tool + ".rules")).write_text(rules)
    for path in SAVED_RULES:
        if path.exists():
            check_paths([path])
            shutil.copyfile(path, backup / path.name)
    print("Сохранены правила файрвола:", backup, flush=True)
    # Stop containers explicitly: live-restore may keep them running after dockerd exits.
    if containers:
        run(*docker, "stop", *[line.split()[0] for line in containers])
    if snap:
        run("snap", "stop", "--disable", "docker")
    if units:
        run("systemctl", "disable", "--now", *units)
    if any(active(u) for u in units):
        raise ValueError("Контейнерный runtime продолжает работать.")
    # Static/custom dockerd can survive stopping the packaged services.
    if subprocess.run(["pgrep", "-x", "dockerd"], stdout=subprocess.DEVNULL).returncode == 0:
        raise ValueError("Найден dockerd вне остановленных служб. Хранилище сохранено.")
    check_paths(paths)
    if snap:
        run("snap", "remove", "--purge", "docker")
    if packages:
        purge_plan(packages)
        run("apt-get", "-y", "purge", *packages)
    for path in paths:
        check_paths([path])
        if path.exists():
            shutil.rmtree(path)
    if managers or sites:
        run("systemctl", "disable", "--now", *managers, *sites)
    if shutil.which("ufw"):
        run("ufw", "--force", "reset")
    for path in SAVED_RULES:
        path.unlink(missing_ok=True)
    for tool, rules in legacy_rules().items():
        if rules.strip():
            run(tool + "-restore", data=empty_legacy(rules))
    run("nft", "flush", "ruleset")
    if run("nft", "list", "ruleset").strip() or any(active(u) for u in units + managers + sites):
        raise ValueError("Служба или правила снова активны. Проверьте автоматизацию провайдера.")
    for rules in legacy_rules().values():
        if any(l.startswith("-A ") or (l.startswith(":") and l.split()[1] != "ACCEPT") for l in rules.splitlines()):
            raise ValueError("Остались правила legacy iptables.")
    print('Проверки служб и файрвола пройдены. Запустите: sudo env SSH_CONNECTION="$SSH_CONNECTION" bash install.sh')


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, EOFError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Подготовка остановлена: {exc}")
