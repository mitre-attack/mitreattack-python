"""Regression tests for SVG subtechnique expansion behavior (issue #169)."""

from pathlib import Path

import pytest
from stix2 import MemoryStore

from mitreattack.navlayers import Layer, ToSvg
from mitreattack.navlayers.exporters.to_svg import SVGConfig


@pytest.fixture
def synthetic_stix_store() -> MemoryStore:
    """Build a minimal offline Enterprise ATT&CK STIX 2.0 MemoryStore with two tactics and subtechniques."""
    return MemoryStore(
        [
            {
                "type": "x-mitre-matrix",
                "id": "x-mitre-matrix--11111111-1111-4111-8111-111111111111",
                "name": "Enterprise ATT&CK",
                "tactic_refs": [
                    "x-mitre-tactic--22222222-2222-4222-8222-222222222221",
                    "x-mitre-tactic--22222222-2222-4222-8222-222222222222",
                ],
            },
            {
                "type": "x-mitre-tactic",
                "id": "x-mitre-tactic--22222222-2222-4222-8222-222222222221",
                "name": "Execution",
                "x_mitre_shortname": "execution",
                "external_references": [{"source_name": "mitre-attack", "external_id": "TA0002"}],
            },
            {
                "type": "x-mitre-tactic",
                "id": "x-mitre-tactic--22222222-2222-4222-8222-222222222222",
                "name": "Persistence",
                "x_mitre_shortname": "persistence",
                "external_references": [{"source_name": "mitre-attack", "external_id": "TA0003"}],
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--33333333-3333-4333-8333-333333333331",
                "name": "Command and Scripting Interpreter",
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
                "x_mitre_platforms": ["Windows"],
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--33333333-3333-4333-8333-333333333332",
                "name": "PowerShell",
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001"}],
                "x_mitre_platforms": ["Windows"],
                "x_mitre_is_subtechnique": True,
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--33333333-3333-4333-8333-333333333333",
                "name": "Scheduled Task/Job",
                "kill_chain_phases": [
                    {"kill_chain_name": "mitre-attack", "phase_name": "execution"},
                    {"kill_chain_name": "mitre-attack", "phase_name": "persistence"},
                ],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1053"}],
                "x_mitre_platforms": ["Windows"],
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--33333333-3333-4333-8333-333333333334",
                "name": "Cron",
                "kill_chain_phases": [
                    {"kill_chain_name": "mitre-attack", "phase_name": "execution"},
                    {"kill_chain_name": "mitre-attack", "phase_name": "persistence"},
                ],
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1053.003"}],
                "x_mitre_platforms": ["Windows"],
                "x_mitre_is_subtechnique": True,
            },
        ]
    )


def _render_svg(tmp_path: Path, store: MemoryStore, layer_dict: dict, config: SVGConfig) -> str:
    """Export a layer dictionary to SVG and return its XML text."""
    layer = Layer(layer_dict)
    exporter = ToSvg(domain="enterprise", source="memorystore", resource=store, config=config)
    svg_file = tmp_path / "out.svg"
    exporter.to_svg(layerInit=layer, filepath=str(svg_file))
    return svg_file.read_text(encoding="utf-8")


def test_svg_config_show_subtechniques_all_expands_matrix(tmp_path: Path, synthetic_stix_store: MemoryStore):
    """Verify SVGConfig(showSubtechniques='all') renders subtechniques for all non-disabled techniques."""
    svg = _render_svg(
        tmp_path,
        synthetic_stix_store,
        {
            "name": "Expand All",
            "domain": "enterprise-attack",
            "versions": {"attack": "14", "navigator": "5.0.0", "layer": "4.5"},
            "techniques": [{"techniqueID": "T1059", "showSubtechniques": True}],
        },
        SVGConfig(showSubtechniques="all"),
    )
    assert 'class="T1059.001"' in svg
    assert 'class="T1053.003"' in svg


def test_svg_config_show_subtechniques_all_respects_disabled_and_hide_disabled(
    tmp_path: Path, synthetic_stix_store: MemoryStore
):
    """Verify disabled techniques are not expanded and tactic-less exclusions hide subtechniques."""
    svg = _render_svg(
        tmp_path,
        synthetic_stix_store,
        {
            "name": "Disabled Filtering",
            "domain": "enterprise-attack",
            "versions": {"attack": "14", "navigator": "5.0.0", "layer": "4.5"},
            "hideDisabled": True,
            "techniques": [
                {"techniqueID": "T1059", "enabled": False},
                {"techniqueID": "T1053.003", "enabled": False},
            ],
        },
        SVGConfig(showSubtechniques="all"),
    )
    assert 'class="T1059"' not in svg
    assert 'class="T1059.001"' not in svg
    assert 'class="T1053"' in svg
    assert 'class="T1053.003"' not in svg


def test_svg_expanded_mode_handles_unset_enabled_and_missing_tactic(tmp_path: Path, synthetic_stix_store: MemoryStore):
    """Verify showSubtechniques='expanded' works when enabled and tactic are omitted on technique entries."""
    svg = _render_svg(
        tmp_path,
        synthetic_stix_store,
        {
            "name": "Unset Enabled and Tactic",
            "domain": "enterprise-attack",
            "versions": {"attack": "14", "navigator": "5.0.0", "layer": "4.5"},
            "techniques": [{"techniqueID": "T1053", "showSubtechniques": True}],
        },
        SVGConfig(showSubtechniques="expanded"),
    )
    assert svg.count('class="T1053.003"') == 2
    assert 'class="T1059.001"' not in svg


def test_svg_expanded_mode_scopes_to_specified_tactic(tmp_path: Path, synthetic_stix_store: MemoryStore):
    """Verify tactic-scoped showSubtechniques only expands that tactic column."""
    svg = _render_svg(
        tmp_path,
        synthetic_stix_store,
        {
            "name": "Single Tactic Expansion",
            "domain": "enterprise-attack",
            "versions": {"attack": "14", "navigator": "5.0.0", "layer": "4.5"},
            "techniques": [{"techniqueID": "T1053", "tactic": "execution", "showSubtechniques": True}],
        },
        SVGConfig(showSubtechniques="expanded"),
    )
    assert svg.count('class="T1053.003"') == 1


def test_svg_expanded_mode_honors_layer_layout_expanded_subtechniques(
    tmp_path: Path, synthetic_stix_store: MemoryStore
):
    """Verify layout.expandedSubtechniques ('all' and 'annotated') is honored in default 'expanded' mode."""
    svg_all = _render_svg(
        tmp_path,
        synthetic_stix_store,
        {
            "name": "Layout All",
            "domain": "enterprise-attack",
            "versions": {"attack": "14", "navigator": "5.0.0", "layer": "4.5"},
            "layout": {"expandedSubtechniques": "all"},
        },
        SVGConfig(showSubtechniques="expanded"),
    )
    assert 'class="T1059.001"' in svg_all
    assert 'class="T1053.003"' in svg_all

    svg_annotated = _render_svg(
        tmp_path,
        synthetic_stix_store,
        {
            "name": "Layout Annotated",
            "domain": "enterprise-attack",
            "versions": {"attack": "14", "navigator": "5.0.0", "layer": "4.5"},
            "layout": {"expandedSubtechniques": "annotated"},
            "techniques": [{"techniqueID": "T1059.001", "score": 50}],
        },
        SVGConfig(showSubtechniques="expanded"),
    )
    assert 'class="T1059.001"' in svg_annotated
    assert 'class="T1053.003"' not in svg_annotated


def test_svg_config_show_subtechniques_none_hides_all_subtechniques(tmp_path: Path, synthetic_stix_store: MemoryStore):
    """Verify SVGConfig(showSubtechniques='none') suppresses subtechniques even when layer expands them."""
    svg = _render_svg(
        tmp_path,
        synthetic_stix_store,
        {
            "name": "Suppress All",
            "domain": "enterprise-attack",
            "versions": {"attack": "14", "navigator": "5.0.0", "layer": "4.5"},
            "layout": {"expandedSubtechniques": "all"},
            "techniques": [{"techniqueID": "T1059", "tactic": "execution", "enabled": True, "showSubtechniques": True}],
        },
        SVGConfig(showSubtechniques="none"),
    )
    assert 'class="T1059.001"' not in svg
    assert 'class="T1053.003"' not in svg
