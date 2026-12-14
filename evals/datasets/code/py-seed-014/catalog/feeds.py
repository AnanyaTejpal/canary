"""Supplier product feeds: suppliers upload an XML file, we import the products."""

from __future__ import annotations

from decimal import Decimal

from lxml import etree

from catalog.models import Product

FEED_PARSER = etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False)


def parse_feed(raw: bytes) -> list[dict]:
    root = etree.fromstring(raw, parser=FEED_PARSER)
    items = []
    for node in root.iterfind("product"):
        items.append(
            {
                "sku": node.findtext("sku", "").strip(),
                "name": node.findtext("name", "").strip(),
                "price": Decimal(node.findtext("price", "0")),
            }
        )
    return items


def import_feed(supplier_id: int, raw: bytes) -> int:
    count = 0
    for item in parse_feed(raw):
        if not item["sku"]:
            continue
        Product.objects.update_or_create(
            supplier_id=supplier_id, sku=item["sku"], defaults={"name": item["name"], "price": item["price"]}
        )
        count += 1
    return count
