"""Tests for MITRE ATT&CK Navigator layer export and manipulation.

This module contains pytest-based tests for the navlayers package, including
layer export to Excel and SVG, config loading, aggregation, version upgrades,
and compatibility checks.

"""

import json
import os
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from stix2 import MemoryStore

from mitreattack.navlayers import (
    Layer,
    LayerOps,
    Link,
    LinkDiv,
    Metadata,
    MetaDiv,
    SVGConfig,
    Technique,
    ToExcel,
    ToSvg,
)
from mitreattack.navlayers.core import _LayerObj
from mitreattack.navlayers.exporters.svg_objects import _hex_to_rgb

from .resources import testing_data


def test_depreciated_tactics_export(tmp_path: Path, memstore_enterprise_latest: MemoryStore):
    """Test exporting a layer with depreciated tactics."""
    lay = Layer(testing_data.example_layer_v3_longer)
    assert isinstance(lay.layer, _LayerObj)

    xlsx_output = tmp_path / "test.xlsx"
    svg_output = tmp_path / "test.svg"

    t = ToExcel(domain=lay.layer.domain, source="memorystore", resource=memstore_enterprise_latest)
    t2 = ToSvg(domain=lay.layer.domain, source="memorystore", resource=memstore_enterprise_latest)
    t.to_xlsx(layerInit=lay, filepath=str(xlsx_output))
    t2.to_svg(layerInit=lay, filepath=str(svg_output))

    assert xlsx_output.exists()
    assert svg_output.exists()


def test_colormap_export(tmp_path: Path, memstore_enterprise_latest: MemoryStore):
    """Test exporting a layer with a gradiant of scores."""
    lay = Layer()
    dir = os.path.dirname(__file__)
    lay.from_file(os.path.join(dir, "resources", "heatmap_example.json"))
    assert isinstance(lay.layer, _LayerObj)

    xlsx_output = tmp_path / "layer.xlsx"
    svg_output = tmp_path / "layer.svg"

    xlsx_exporter = ToExcel(domain=lay.layer.domain, source="memorystore", resource=memstore_enterprise_latest)
    svg_exporter = ToSvg(domain=lay.layer.domain, source="memorystore", resource=memstore_enterprise_latest)
    xlsx_exporter.to_xlsx(layerInit=lay, filepath=str(xlsx_output))
    svg_exporter.to_svg(layerInit=lay, filepath=str(svg_output))

    assert xlsx_output.exists()
    assert svg_output.exists()


@pytest.mark.skip(reason="For some reason there is a Unicode decode error here, possibly with the test data?")
def test_config_load(tmp_path: Path, memstore_enterprise_latest: MemoryStore):
    """Test loading a SVG config."""
    lay = Layer(testing_data.example_layer_v3_all)
    assert isinstance(lay.layer, _LayerObj)

    svg_output = tmp_path / "example.svg"

    svg_exporter = ToSvg(domain=lay.layer.domain, source="memorystore", resource=memstore_enterprise_latest)
    svg_exporter.config.load_from_file("resources/demo.json")
    svg_exporter.to_svg(layerInit=lay, filepath=str(svg_output))

    assert Path(svg_output).exists()


@pytest.mark.slow
def test_aggregate(tmp_path: Path, memstore_enterprise_latest: MemoryStore):
    """Test aggregate layer exports (agg configurations are present in each layer)."""
    listing = [
        testing_data.agg_layer_1,
        testing_data.agg_layer_2,
        testing_data.agg_layer_3,
        testing_data.agg_layer_5,
        testing_data.agg_layer_6,
        testing_data.agg_layer_7,
    ]
    for lay in listing:
        test_layer = Layer()
        test_layer.from_str(lay)
        assert isinstance(test_layer.layer, _LayerObj)
        xlsx_output = tmp_path / f"layer-{test_layer.layer.name}.xlsx"
        svg_output = tmp_path / f"layer-{test_layer.layer.name}.svg"

        xlsx_exporter = ToExcel(
            domain=test_layer.layer.domain, source="memorystore", resource=memstore_enterprise_latest
        )
        svg_exporter = ToSvg(domain=test_layer.layer.domain, source="memorystore", resource=memstore_enterprise_latest)

        xlsx_exporter.to_xlsx(layerInit=test_layer, filepath=str(xlsx_output))
        svg_exporter.to_svg(layerInit=test_layer, filepath=str(svg_output))

        assert xlsx_output.exists()
        assert svg_output.exists()


def test_upgrades():
    """Test layer version auto-upgrade functionality."""
    lay = Layer()
    lay2 = Layer()
    lay3 = Layer()
    lay.from_dict(testing_data.example_layer_v3_dict)
    lay2.from_dict(testing_data.example_layer_v42_dict)
    lay3.from_dict(testing_data.example_layer_v43_dict)

    out1 = lay.to_dict()
    out2 = lay2.to_dict()
    out3 = lay3.to_dict()

    assert isinstance(out1, dict)
    assert isinstance(out2, dict)
    assert isinstance(out3, dict)

    assert all(
        [
            (out3[x] == out1[x], x)
            for x in out3
            if x
            not in [
                "versions",
                "techniques",
                "metadata",
                "gradient",
                "selectSubtechniquesWithParent",
                "layout",
                "selectVisibleTechniques",
            ]
        ]
    )
    assert all([out3[x] == out2[x] for x in out3 if x not in ["versions", "techniques", "metadata", "gradient"]])
    assert all(["4.5" == x["versions"]["layer"] for x in [out1, out2, out3]])


def test_layer_ops():
    """Test layer lambda computation functionality."""

    def get_layers_by_name(test_layers):
        layers_dict["Endgame"] = Layer()
        layers_dict["Endgame"].from_str(test_layers[0])
        layers_dict["Red2"] = Layer()
        layers_dict["Red2"].from_str(test_layers[1])
        return layers_dict

    def build_combined_layer(layers_dict):
        lo = LayerOps(score=lambda x: sum(x) / len(x))
        return lo.process(list(layers_dict.values()))

    layers_dict = {}
    layers_dict = get_layers_by_name([testing_data.example_layer_v3_longer, testing_data.example_layer_v3_all])
    out_layer = build_combined_layer(layers_dict)
    assert isinstance(out_layer, Layer)


def test_direct_meta():
    """Test direct metadata assignment."""
    Layer(init_data={"name": "Layer A", "domain": "enterprise-attack"})
    layer_technique = Technique(tID="T1003")
    layer_technique.metadata = [Metadata(name="Metadata", value="1"), MetaDiv(active=True)]
    layer_technique2 = Technique(tID="T1004")
    layer_technique2.metadata = [dict(name="Metadata", value="1"), dict(name="DIVIDER", value=True)]
    assert layer_technique.metadata[0].get_dict() == layer_technique2.metadata[0].get_dict()
    assert layer_technique.metadata[1].get_dict() == layer_technique2.metadata[1].get_dict()


def test_direct_link():
    """Test direct link assignment."""
    layer_technique = Technique(tID="T1003")
    layer_technique.links = [Link(label="test", url="127.0.0.1"), LinkDiv(divider=True)]
    layer_technique2 = Technique(tID="T1004")
    layer_technique2.links = [dict(label="test", url="127.0.0.1"), dict(divider=True)]
    assert layer_technique.links[0].get_dict() == layer_technique2.links[0].get_dict()
    assert layer_technique.links[1].get_dict() == layer_technique2.links[1].get_dict()


def test_compat(tmp_path: Path):
    """Test layer compatibility and color/unicode preservation."""
    layer_dict = testing_data.compat
    layer_file = Layer()
    json_output = tmp_path / "output.json"

    layer_file.from_dict(layer_dict)
    layer_file.to_file(str(json_output))

    with open(str(json_output), "r", encoding="utf-16") as fio:
        output = json.load(fio)
    # check both 8-hex color and unicode preservation

    assert output["description"] == layer_dict["description"]
    assert output["gradient"] == layer_dict["gradient"]


def test_hex_to_rgb_parsing_and_fallback():
    """Test _hex_to_rgb handles 3/6/8-digit hex strings and falls back on invalid inputs."""
    assert _hex_to_rgb("#205b8f") == (32, 91, 143)
    assert _hex_to_rgb("#abc") == (170, 187, 204)
    assert _hex_to_rgb("#205b8fff") == (32, 91, 143)
    assert _hex_to_rgb("not-a-color") == (221, 221, 221)
    assert _hex_to_rgb("205b8f") == (221, 221, 221)
    assert _hex_to_rgb("##205b8f") == (221, 221, 221)
    assert _hex_to_rgb("#12") == (221, 221, 221)
    assert _hex_to_rgb("#zzzzzz") == (221, 221, 221)
    assert _hex_to_rgb(None) == (221, 221, 221)


def test_svg_config_tactic_row_background_defaults_and_validation(tmp_path: Path):
    """Test SVGConfig tacticRowBackground and showTacticRowBackground options."""
    default_cfg = SVGConfig()
    assert default_cfg.showTacticRowBackground is None
    assert default_cfg.tacticRowBackground is None
    assert "showTacticRowBackground" in str(default_cfg)
    assert "tacticRowBackground" in str(default_cfg)

    # Invalid initial args should remain None without raising
    invalid_init_cfg = SVGConfig(showTacticRowBackground="yes", tacticRowBackground="bad")
    assert invalid_init_cfg.showTacticRowBackground is None
    assert invalid_init_cfg.tacticRowBackground is None

    cfg = SVGConfig(showTacticRowBackground=True, tacticRowBackground="#205b8f")
    assert cfg.showTacticRowBackground is True
    assert cfg.tacticRowBackground == "#205b8f"

    cfg.tacticRowBackground = "#abc"
    assert cfg.tacticRowBackground == "#abc"

    cfg.tacticRowBackground = "#205b8fff"
    assert cfg.tacticRowBackground == "#205b8fff"

    # Invalid values should be ignored and keep previous valid values
    cfg.showTacticRowBackground = "yes"
    assert cfg.showTacticRowBackground is True
    cfg.tacticRowBackground = "205b8f"
    assert cfg.tacticRowBackground == "#205b8fff"
    cfg.tacticRowBackground = "#zzzzzz"
    assert cfg.tacticRowBackground == "#205b8fff"
    cfg.tacticRowBackground = 123
    assert cfg.tacticRowBackground == "#205b8fff"

    # Resetting back to None should succeed
    cfg.showTacticRowBackground = None
    cfg.tacticRowBackground = None
    assert cfg.showTacticRowBackground is None
    assert cfg.tacticRowBackground is None

    # Save and reload round-trip with explicit values
    cfg.showTacticRowBackground = True
    cfg.tacticRowBackground = "#abc"
    cfg_file = tmp_path / "svg_config.json"
    cfg.save_to_file(str(cfg_file))
    loaded = SVGConfig()
    loaded.load_from_file(str(cfg_file))
    assert loaded.showTacticRowBackground is True
    assert loaded.tacticRowBackground == "#abc"

    # Save and reload round-trip with default None values
    default_file = tmp_path / "svg_config_default.json"
    default_cfg.save_to_file(str(default_file))
    loaded_default = SVGConfig(showTacticRowBackground=True, tacticRowBackground="#205b8f")
    loaded_default.load_from_file(str(default_file))
    assert loaded_default.showTacticRowBackground is None
    assert loaded_default.tacticRowBackground is None


def _parse_tactic_headers_and_names(svg_path: Path):
    """Return lists of TacticHeader rects, TacticName texts, and paint-order verification."""
    tree = ET.parse(svg_path)
    root = tree.getroot()
    headers = []
    names = []
    paint_order_ok = True
    for elem in root.iter():
        if elem.tag.endswith("g"):
            children = list(elem)
            header_idx = None
            name_idx = None
            for idx, child in enumerate(children):
                if child.tag.endswith("rect") and child.attrib.get("class") == "TacticHeader":
                    header_idx = idx
                    headers.append(child)
                elif child.tag.endswith("g"):
                    for sub in child:
                        if sub.tag.endswith("text") and sub.attrib.get("class") == "TacticName":
                            name_idx = idx
                            names.append(sub)
            if header_idx is not None and (name_idx is None or header_idx >= name_idx):
                paint_order_ok = False
    return headers, names, paint_order_ok


def test_svg_export_tactic_row_background_from_layer(tmp_path: Path, memstore_enterprise_latest: MemoryStore):
    """Test SVG export honors layer showTacticRowBackground and tacticRowBackground."""
    # Dark custom color from layer (also checks stroke and SVG paint order)
    lay_dark = Layer(testing_data.example_layer_v3_all)
    assert isinstance(lay_dark.layer, _LayerObj)
    lay_dark.layer.showTacticRowBackground = True
    lay_dark.layer.tacticRowBackground = "#205b8f"
    svg_dark = tmp_path / "dark.svg"
    ToSvg(domain=lay_dark.layer.domain, source="memorystore", resource=memstore_enterprise_latest).to_svg(
        layerInit=lay_dark, filepath=str(svg_dark)
    )
    headers, names, paint_order_ok = _parse_tactic_headers_and_names(svg_dark)
    assert paint_order_ok
    assert len(headers) > 0
    assert len(headers) == len(names)
    assert all("fill: rgb(32, 91, 143)" in h.attrib.get("style", "") for h in headers)
    assert all(h.attrib.get("stroke") == "#6B7279" for h in headers)
    assert all(n.attrib.get("fill") == "white" for n in names)

    # Layer enables background without specifying color -> default #dddddd (light)
    lay_default_color = Layer(
        init_data={
            "name": "Default Tactic BG",
            "domain": "enterprise-attack",
            "versions": {"attack": "16", "layer": "4.5", "navigator": "5.1.0"},
            "showTacticRowBackground": True,
        }
    )
    assert isinstance(lay_default_color.layer, _LayerObj)
    svg_default_color = tmp_path / "default_color.svg"
    ToSvg(domain=lay_default_color.layer.domain, source="memorystore", resource=memstore_enterprise_latest).to_svg(
        layerInit=lay_default_color, filepath=str(svg_default_color)
    )
    headers, names, paint_order_ok = _parse_tactic_headers_and_names(svg_default_color)
    assert paint_order_ok
    assert len(headers) > 0
    assert len(headers) == len(names)
    assert all("fill: rgb(221, 221, 221)" in h.attrib.get("style", "") for h in headers)
    assert all("fill" not in n.attrib for n in names)

    # Malformed color on layer falls back gracefully to #dddddd
    lay_bad_color = Layer(testing_data.example_layer_v3_all)
    assert isinstance(lay_bad_color.layer, _LayerObj)
    lay_bad_color.layer.showTacticRowBackground = True
    lay_bad_color.layer.tacticRowBackground = "not-a-color"
    svg_bad_color = tmp_path / "bad_color.svg"
    ToSvg(domain=lay_bad_color.layer.domain, source="memorystore", resource=memstore_enterprise_latest).to_svg(
        layerInit=lay_bad_color, filepath=str(svg_bad_color)
    )
    headers, names, paint_order_ok = _parse_tactic_headers_and_names(svg_bad_color)
    assert paint_order_ok
    assert len(headers) > 0
    assert all("fill: rgb(221, 221, 221)" in h.attrib.get("style", "") for h in headers)

    # Layer disables background -> no TacticHeader rects
    lay_off = Layer(testing_data.example_layer_v3_all)
    assert isinstance(lay_off.layer, _LayerObj)
    lay_off.layer.showTacticRowBackground = False
    svg_off = tmp_path / "off.svg"
    ToSvg(domain=lay_off.layer.domain, source="memorystore", resource=memstore_enterprise_latest).to_svg(
        layerInit=lay_off, filepath=str(svg_off)
    )
    headers, names, paint_order_ok = _parse_tactic_headers_and_names(svg_off)
    assert paint_order_ok
    assert len(headers) == 0
    assert len(names) > 0


def test_svg_export_tactic_row_background_config_overrides_layer(
    tmp_path: Path, memstore_enterprise_latest: MemoryStore
):
    """Test SVGConfig showTacticRowBackground and tacticRowBackground override layer settings."""
    # Config turns on with 3-digit dark hex and custom tableBorderColor even when layer has False
    lay_off = Layer(testing_data.example_layer_v3_all)
    assert isinstance(lay_off.layer, _LayerObj)
    lay_off.layer.showTacticRowBackground = False
    lay_off.layer.tacticRowBackground = "#dddddd"
    cfg_on = SVGConfig(showTacticRowBackground=True, tacticRowBackground="#123", tableBorderColor="#445566")
    svg_on = tmp_path / "override_on.svg"
    ToSvg(domain=lay_off.layer.domain, source="memorystore", resource=memstore_enterprise_latest, config=cfg_on).to_svg(
        layerInit=lay_off, filepath=str(svg_on)
    )
    headers, names, paint_order_ok = _parse_tactic_headers_and_names(svg_on)
    assert paint_order_ok
    assert len(headers) > 0
    assert len(headers) == len(names)
    assert all("fill: rgb(17, 34, 51)" in h.attrib.get("style", "") for h in headers)
    assert all(h.attrib.get("stroke") == "#445566" for h in headers)
    assert all(n.attrib.get("fill") == "white" for n in names)

    # Config explicitly disables even when layer has True
    lay_on = Layer(testing_data.example_layer_v3_all)
    assert isinstance(lay_on.layer, _LayerObj)
    lay_on.layer.showTacticRowBackground = True
    lay_on.layer.tacticRowBackground = "#205b8f"
    cfg_off = SVGConfig(showTacticRowBackground=False)
    svg_off = tmp_path / "override_off.svg"
    ToSvg(domain=lay_on.layer.domain, source="memorystore", resource=memstore_enterprise_latest, config=cfg_off).to_svg(
        layerInit=lay_on, filepath=str(svg_off)
    )
    headers, names, paint_order_ok = _parse_tactic_headers_and_names(svg_off)
    assert paint_order_ok
    assert len(headers) == 0
    assert all("fill" not in n.attrib for n in names)
