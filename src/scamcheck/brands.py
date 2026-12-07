"""The brand list: companies scammers imitate, with their verified official addresses.

Every official address here was checked against at least two independent,
authoritative sources (see docs/brands-sources.md). A wrong entry here could make
a scam site look official, so add companies with the same care.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Brand:
    name: str
    country: str  # "US" or "DO"
    category: str
    official_domains: tuple[str, ...]  # what the company owns and uses, e.g. ("paypal.com",)
    keywords: tuple[str, ...]  # names scammers put inside fake addresses, e.g. ("paypal",)

    def __post_init__(self) -> None:
        # A plain string here instead of a tuple would make "is this official?" match
        # pieces of text ("fargo.com" inside "wellsfargo.com"). Refuse to load.
        for value in (self.official_domains, self.keywords):
            if not isinstance(value, tuple) or not all(isinstance(item, str) for item in value):
                raise TypeError(f"{self.name}: official_domains and keywords must be tuples of strings")


BRANDS: tuple[Brand, ...] = (
    Brand('Chase', 'US', 'bank',
          ('chase.com', 'jpmorganchase.com'), ('chase', 'jpmorgan')),
    Brand('Bank of America', 'US', 'bank',
          ('bankofamerica.com', 'bofa.com'), ('bankofamerica', 'bofa')),
    Brand('Wells Fargo', 'US', 'bank',
          ('wellsfargo.com', 'wf.com'), ('wellsfargo',)),
    Brand('Citibank', 'US', 'bank',
          ('citi.com', 'citibank.com'), ('citibank', 'citi')),
    Brand('Capital One', 'US', 'bank',
          ('capitalone.com',), ('capitalone',)),
    Brand('American Express', 'US', 'bank',
          ('americanexpress.com', 'aexp.com'), ('americanexpress', 'amex')),
    Brand('Discover', 'US', 'bank',
          ('discover.com', 'discovercard.com'), ('discovercard',)),
    Brand('PNC', 'US', 'bank',
          ('pnc.com', 'pncbank.com'), ('pncbank', 'pnc')),
    Brand('TD Bank', 'US', 'bank',
          ('td.com', 'tdbank.com'), ('tdbank',)),
    Brand('U.S. Bank', 'US', 'bank',
          ('usbank.com',), ('usbank',)),
    Brand('Navy Federal Credit Union', 'US', 'bank',
          ('navyfederal.org',), ('navyfederal', 'navyfed')),
    Brand('PayPal', 'US', 'payments',
          ('paypal.com',), ('paypal',)),
    Brand('Venmo', 'US', 'payments',
          ('venmo.com',), ('venmo',)),
    Brand('Zelle', 'US', 'payments',
          ('zelle.com', 'zellepay.com'), ('zellepay', 'zelle')),
    Brand('Cash App', 'US', 'payments',
          ('cash.app', 'squareup.com', 'square.com', 'cash.me'), ('cashapp',)),
    Brand('USPS', 'US', 'delivery',
          ('usps.com', 'usps.gov'), ('usps',)),
    Brand('UPS', 'US', 'delivery',
          ('ups.com',), ('ups',)),
    Brand('FedEx', 'US', 'delivery',
          ('fedex.com',), ('fedex',)),
    Brand('DHL', 'US', 'delivery',
          ('dhl.com',), ('dhlexpress', 'dhl')),
    Brand('Amazon', 'US', 'shopping',
          ('amazon.com',), ('amazon',)),
    Brand('Walmart', 'US', 'shopping',
          ('walmart.com', 'wal-mart.com'), ('walmart',)),
    Brand('Costco', 'US', 'shopping',
          ('costco.com',), ('costco',)),
    Brand('IRS', 'US', 'government',
          ('irs.gov',), ('internalrevenue', 'irs')),
    Brand('Social Security Administration', 'US', 'government',
          ('ssa.gov',), ('socialsecurity',)),
    Brand('Medicare', 'US', 'government',
          ('medicare.gov', 'cms.gov'), ('medicare',)),
    Brand('USCIS', 'US', 'government',
          ('uscis.gov', 'dhs.gov'), ('uscis',)),
    Brand('E-ZPass New York', 'US', 'tolls',
          ('e-zpassny.com', 'ezpassny.com'), ('ezpassny', 'tollsny')),
    Brand('New Jersey E-ZPass', 'US', 'tolls',
          ('ezpassnj.com',), ('ezpassnj',)),
    Brand('SunPass', 'US', 'tolls',
          ('sunpass.com',), ('sunpass',)),
    Brand('Apple', 'US', 'tech',
          ('apple.com',), ('appleid', 'icloud', 'apple')),
    Brand('Microsoft', 'US', 'tech',
          ('microsoft.com', 'microsoftonline.com', 'office.com'), ('microsoft', 'office365', 'm365')),
    Brand('Google', 'US', 'tech',
          ('google.com',), ('google', 'gmail')),
    Brand('Netflix', 'US', 'tech',
          ('netflix.com',), ('netflix',)),
    Brand('Facebook', 'US', 'tech',
          ('facebook.com', 'fb.com', 'meta.com'), ('facebook',)),
    Brand('Instagram', 'US', 'tech',
          ('instagram.com', 'meta.com'), ('instagram',)),
    Brand('WhatsApp', 'US', 'tech',
          ('whatsapp.com',), ('whatsapp',)),
    Brand('AT&T', 'US', 'telecom',
          ('att.com',), ('attwireless', 'att')),
    Brand('Verizon', 'US', 'telecom',
          ('verizon.com', 'verizonwireless.com'), ('verizon',)),
    Brand('T-Mobile', 'US', 'telecom',
          ('t-mobile.com',), ('tmobile',)),
    Brand('Spectrum', 'US', 'telecom',
          ('spectrum.com', 'spectrum.net', 'charter.com'), ('myspectrum',)),
    Brand('Coinbase', 'US', 'tech',
          ('coinbase.com',), ('coinbase',)),
    Brand('Western Union', 'US', 'money_transfer',
          ('westernunion.com', 'wu.com'), ('westernunion',)),
    Brand('MoneyGram', 'US', 'money_transfer',
          ('moneygram.com',), ('moneygram',)),
    Brand('Remitly', 'US', 'money_transfer',
          ('remitly.com',), ('remitly',)),
    Brand('Ria Money Transfer', 'US', 'money_transfer',
          ('riamoneytransfer.com',), ('riamoney',)),
    Brand('Banreservas', 'DO', 'bank',
          ('banreservas.com',), ('banreservas',)),
    Brand('Banco Popular Dominicano', 'DO', 'bank',
          ('popularenlinea.com', 'bpd.com.do'), ('popularenlinea', 'bancopopular', 'bpd')),
    Brand('Banco BHD', 'DO', 'bank',
          ('bhd.com.do', 'bhdleon.com.do'), ('bhdleon', 'bancobhd')),
    Brand('Scotiabank Republica Dominicana', 'DO', 'bank',
          ('scotiabank.com',), ('scotiabank',)),
    Brand('APAP (Asociacion Popular de Ahorros y Prestamos)', 'DO', 'bank',
          ('apap.com.do',), ('apap', 'asociacionpopular')),
    Brand('Banco Santa Cruz', 'DO', 'bank',
          ('bsc.com.do',), ('bancosantacruz',)),
    Brand('Banesco Republica Dominicana', 'DO', 'bank',
          ('banesco.com.do', 'banesco.com'), ('banesco',)),
    Brand('Banco Promerica Republica Dominicana', 'DO', 'bank',
          ('promerica.com.do',), ('promerica',)),
    Brand('Asociacion Cibao de Ahorros y Prestamos', 'DO', 'bank',
          ('cibao.com.do',), ('asociacioncibao',)),
    Brand('Claro Republica Dominicana', 'DO', 'telecom',
          ('claro.com.do',), ('miclaro', 'clarord')),
    Brand('Altice USA (Optimum)', 'US', 'telecom',
          ('alticeusa.com',), ('alticeusa',)),
    Brand('Altice Dominicana', 'DO', 'telecom',
          ('altice.com.do',), ('altice',)),
    Brand('Viva (Republica Dominicana)', 'DO', 'telecom',
          ('viva.com.do',), ()),
    Brand('Edesur Dominicana', 'DO', 'utility',
          ('edesur.com.do',), ('edesur',)),
    Brand('Edenorte Dominicana', 'DO', 'utility',
          ('edenorte.com.do',), ('edenorte',)),
    Brand('Edeeste', 'DO', 'utility',
          ('edeeste.com.do',), ('edeeste',)),
    Brand('DGII', 'DO', 'government',
          ('dgii.gov.do',), ('dgii',)),
    Brand('Caribe Express', 'DO', 'money_transfer',
          ('caribeexpress.com.do',), ('caribeexpress',)),
    Brand('Vimenca', 'DO', 'money_transfer',
          ('bancovimenca.com', 'vimencawu.com.do'), ('vimenca',)),
)


# Addresses that belong to real companies but where anyone can publish a page, a
# form, or a file in minutes. A link here proves nothing about who made the page.
ANYONE_CAN_POST_HOSTS = frozenset({
    "docs.google.com", "drive.google.com", "sites.google.com", "script.google.com",
    "storage.googleapis.com", "firebasestorage.googleapis.com",
    "forms.office.com", "forms.microsoft.com", "sway.office.com", "onedrive.live.com",
    "api.whatsapp.com", "chat.whatsapp.com",
})
ANYONE_CAN_POST_OWNERS = frozenset({
    "forms.gle", "googleusercontent.com", "sharepoint.com", "1drv.ms",
    "dropbox.com", "dropboxusercontent.com", "wetransfer.com", "we.tl",
    "linktr.ee", "canva.site", "notion.site", "typeform.com", "jotform.com",
    "wixsite.com", "weebly.com", "square.site", "godaddysites.com", "mailchimpsites.com",
    "wa.me", "t.me", "telegra.ph", "ipfs.io",
    "paypal.me", "cash.me", "amazonaws.com",  # anyone can make a payment-request link / host a site
})

# Free email services: anyone can get an address here, so the address says nothing
# about who sent the message. Companies don't email customers from these.
FREE_EMAIL = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
    "yahoo.com", "ymail.com", "aol.com", "icloud.com", "me.com", "mac.com", "proton.me",
    "protonmail.com", "gmx.com", "mail.com", "zoho.com", "yandex.com", "att.net", "verizon.net",
    "comcast.net", "hotmail.es", "outlook.es", "yahoo.es",
})
