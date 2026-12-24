from typing import Literal

from pydantic import BaseModel

OSFamily = Literal[
    "ubuntu",
    "debian",
    "fedora",
    "rhel",
    "opensuse",
    "windows",
    "macos",
    "npm",
    "pip",
    "maven",
]


class RemediationStep(BaseModel):
    os_family: OSFamily
    text: str
    verification: str
    source: str
    citation: str


COMMANDS: dict[OSFamily, tuple[str, str]] = {
    "ubuntu": ("sudo apt update && sudo apt upgrade", "dpkg-query -W"),
    "debian": ("sudo apt update && sudo apt upgrade", "dpkg-query -W"),
    "fedora": ("sudo dnf upgrade", "rpm -q"),
    "rhel": ("sudo yum update", "rpm -q"),
    "opensuse": ("sudo zypper update", "rpm -q"),
    "windows": ("Install the latest Windows Update/KB from Microsoft Update", "Get-HotFix"),
    "macos": ("softwareupdate --install --all", "softwareupdate --list"),
    "npm": ("npm update", "npm outdated"),
    "pip": ("python -m pip install --upgrade", "python -m pip show"),
    "maven": ("mvn versions:use-latest-releases", "mvn dependency:tree"),
}


def build_remediation(
    os_family: OSFamily,
    source: str,
    citation: str,
) -> RemediationStep:
    command, verification = COMMANDS[os_family]
    return RemediationStep(
        os_family=os_family,
        text=command,
        verification=verification,
        source=source,
        citation=citation,
    )
