# Copyright (c) 2024 Cisco Systems, Inc. and its affiliates.
# Use of this source code is governed by a BSD-style
# license that can be found in the LICENSE file.
#
# SPDX-License-Identifier: bsd

import re
from pathlib import Path
from typing import Optional, Union

from jinja2 import Environment, FileSystemLoader
from passlib.hash import sha512_crypt

from .utils import (
    CML_BACKUP_LAB_DEFINITION_DIR,
    CML_DEPLOY_LAB_DEFINITION_DIR,
    MANAGER_CONFIGS_DIR,
    ORG_NAME,
    VALIDATOR_FQDN,
    get_sdwan_lab_parameters,
    load_certificate_details,
    setup_logging,
    track_progress,
)


def _write_or_print(
    output_dir: Optional[Path], filename: str, content: str, heading: str
) -> None:
    if output_dir:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / filename).write_text(content, encoding="utf-8")
    else:
        print(f"\n=== {heading} ===\n")
        print(content.rstrip())


def _render_edge_sdwan_bootstrap(
    env: Environment, root_ca: str, org_name: str, validator_fqdn: str
) -> str:
    template = env.get_template("edge-cloud-init.j2")
    rendered = template.render(
        root_ca=root_ca,
        org_name=org_name,
        validator_fqdn=validator_fqdn,
        uuid="<UUID>",
        config="<EDGE_RUNNING_CONFIG>",
    )
    rendered = re.sub(r"(otp\s*:\s*)\w+", r"\1<OTP>", rendered)
    return rendered


def _render_edge_sdrouting_bootstrap(
    env: Environment,
    root_ca: str,
    org_name: str,
    validator_fqdn: str,
    ip_type: str,
    edge_num: str,
) -> str:
    template = env.get_template("sdrouting-cloud-init.j2")
    template_ip_type = (
        "ipv4" if ip_type == "v4" else "ipv6" if ip_type == "v6" else "dual"
    )
    return template.render(
        root_ca=root_ca,
        org_name=org_name,
        validator_fqdn=validator_fqdn,
        uuid="<UUID>",
        token="<OTP>",
        next_num_str=edge_num,
        ip_type=template_ip_type,
    )


def _list_device_templates(config_dir: Path) -> list[str]:
    template_dir = config_dir / "device_templates" / "template"
    if not template_dir.exists():
        return []
    return sorted([path.name for path in template_dir.glob("*.json")])


def main(
    manager_ip: str,
    manager_mask: str,
    manager_gateway: str,
    manager_user: str,
    manager_password: str,
    ip_type: str,
    dns_server: str,
    output_dir: Optional[str],
    org_name: str,
    validator_fqdn: str,
    edge_mode: str,
    edge_num: str,
    software_version: Optional[str],
    config_version: int,
    loglevel: Union[int, str],
) -> None:
    log = setup_logging(loglevel)
    track_progress(log, "Preparing configuration previews...")

    _, _, ca_chain = load_certificate_details()
    encrypted_manager_password = sha512_crypt.encrypt(manager_password, rounds=5000)

    deploy_env = Environment(
        loader=FileSystemLoader(CML_DEPLOY_LAB_DEFINITION_DIR), trim_blocks=True
    )
    backup_env = Environment(
        loader=FileSystemLoader(CML_BACKUP_LAB_DEFINITION_DIR), trim_blocks=True
    )

    manager_config = deploy_env.get_template("manager-cloud-init.j2").render(
        root_ca=ca_chain,
        org_name=org_name,
        validator_fqdn=validator_fqdn,
        manager_num="1",
        manager_user=manager_user,
        manager_pass=encrypted_manager_password,
        manager_external_ip=manager_ip,
        external_subnet_mask=manager_mask,
        external_gateway=manager_gateway,
        ip_type=ip_type,
        patty_used=False,
    )
    controller_config = deploy_env.get_template("controller-cloud-init.j2").render(
        root_ca=ca_chain,
        org_name=org_name,
        validator_fqdn=validator_fqdn,
        controller_num="01",
        ip_type=ip_type,
    )
    validator_config = deploy_env.get_template("validator-cloud-init.j2").render(
        root_ca=ca_chain,
        org_name=org_name,
        validator_fqdn=validator_fqdn,
        validator_num="01",
        ip_type=ip_type,
    )

    output_path = Path(output_dir) if output_dir else None
    _write_or_print(
        output_path,
        "manager-cloud-init.cfg",
        manager_config,
        "SD-WAN Manager (vManage) cloud-init",
    )
    _write_or_print(
        output_path,
        "controller-cloud-init.cfg",
        controller_config,
        "SD-WAN Controller (vSmart) cloud-init",
    )
    _write_or_print(
        output_path,
        "validator-cloud-init.cfg",
        validator_config,
        "SD-WAN Validator (vBond) cloud-init",
    )

    if edge_mode == "sdwan":
        edge_config = _render_edge_sdwan_bootstrap(
            backup_env, ca_chain, org_name, validator_fqdn
        )
        _write_or_print(
            output_path,
            "edge-bootstrap-sdwan.cfg",
            edge_config,
            "WAN Edge (SD-WAN) bootstrap example",
        )
    elif edge_mode == "sdrouting":
        edge_config = _render_edge_sdrouting_bootstrap(
            deploy_env, ca_chain, org_name, validator_fqdn, ip_type, edge_num
        )
        _write_or_print(
            output_path,
            "edge-bootstrap-sdrouting.cfg",
            edge_config,
            "WAN Edge (SD-Routing) bootstrap example",
        )

    if software_version:
        _, config_version = get_sdwan_lab_parameters(software_version)

    config_dir = Path(MANAGER_CONFIGS_DIR) / f"v{config_version}_ip{ip_type}"
    template_files = _list_device_templates(config_dir)

    print("\n=== vManage template bundle ===\n")
    print(f"Config bundle path: {config_dir}")
    if template_files:
        print("Device template JSON files:")
        for name in template_files:
            print(f"- {name}")
    else:
        print("No device templates found in the bundle directory.")

    print("\n=== Notes ===\n")
    print(f"- Org name: {org_name}")
    print(f"- vBond address (validator): {validator_fqdn}")
    print(f"- DNS server (transport/VPN0): {dns_server}")
    print("- This tool's templates use enterprise root CA by default.")
    print("  If you want vManage-signed certs, skip the root CA install steps.")
