# Brand list sources

Every official address in `src/scamcheck/brands.py` was confirmed by at least two independent,
authoritative sources (regulator lists such as FDIC BankFind and the Dominican Superintendencia
de Bancos, Wikidata, the developer details on official Play Store / App Store apps, .gov pages,
and the companies' own security pages). Search results, ads, and redirects never counted.
Researched 2026-12-07.

Notes:
- Tolls are state-specific: E-ZPass New York and New Jersey have different sites, so "ezpass" alone
  is not used as a name (it would flag other states' real sites). SunPass is Florida only.
- Wikidata's "Edesur" and "Banco Santa Cruz" are Argentine companies; only the .com.do domains are used.
- Free email services (gmail.com, outlook.com, icloud.com...) are not official addresses of anyone:
  anyone can send from them.
- Caribe Express rests on its two app-store listings (the regulator page lists no website).

| Company | Country | Official addresses | Sources |
|---|---|---|---|
| Chase | US | chase.com, jpmorganchase.com | https://www.wikidata.org/wiki/Q524629<br>https://play.google.com/store/apps/details?id=com.chase.sig.android<br>https://api.fdic.gov/banks/institutions?filters=CERT:628<br>https://www.wikidata.org/wiki/Q192314 |
| Bank of America | US | bankofamerica.com, bofa.com | https://www.wikidata.org/wiki/Q487907<br>https://api.fdic.gov/banks/institutions?filters=CERT:3510<br>https://play.google.com/store/apps/details?id=com.infonow.bofa<br>https://web.bankofamerica.com/en/security/report-suspicious-activity |
| Wells Fargo | US | wellsfargo.com | https://www.wikidata.org/wiki/Q744149<br>https://api.fdic.gov/banks/institutions?filters=CERT:3511<br>https://play.google.com/store/apps/details?id=com.wf.wellsfargomobile |
| Citibank | US | citi.com, citibank.com | https://www.wikidata.org/wiki/Q857063<br>https://api.fdic.gov/banks/institutions?filters=CERT:7213<br>https://play.google.com/store/apps/details?id=com.citi.citimobile |
| Capital One | US | capitalone.com | https://www.wikidata.org/wiki/Q1034654<br>https://api.fdic.gov/banks/institutions?filters=CERT:4297<br>https://play.google.com/store/apps/details?id=com.konylabs.capitalone |
| American Express | US | americanexpress.com, aexp.com | https://www.wikidata.org/wiki/Q194360<br>https://api.fdic.gov/banks/institutions?filters=CERT:27471<br>https://play.google.com/store/apps/details?id=com.americanexpress.android.acctsvcs.us<br>https://www.americanexpress.com/en-us/careers/recruitment-fraud/ |
| Discover | US | discover.com | https://www.wikidata.org/wiki/Q5281775<br>https://play.google.com/store/apps/details?id=com.discoverfinancial.mobile<br>https://apps.apple.com/us/app/id338010821 |
| PNC | US | pnc.com | https://www.wikidata.org/wiki/Q38928<br>https://api.fdic.gov/banks/institutions?filters=CERT:6384<br>https://play.google.com/store/apps/details?id=com.pnc.ecommerce.mobile |
| TD Bank | US | td.com | https://api.fdic.gov/banks/institutions?filters=CERT:18409<br>https://www.wikidata.org/wiki/Q7669891<br>https://apps.apple.com/us/app/id382107453 |
| U.S. Bank | US | usbank.com | https://www.wikidata.org/wiki/Q739084<br>https://api.fdic.gov/banks/institutions?filters=CERT:6548<br>https://play.google.com/store/apps/details?id=com.usbank.mobilebanking |
| Navy Federal Credit Union | US | navyfederal.org | https://www.wikidata.org/wiki/Q6982632<br>https://play.google.com/store/apps/details?id=com.navyfederal.android |
| PayPal | US | paypal.com | https://www.wikidata.org/wiki/Q483959<br>https://play.google.com/store/apps/details?id=com.paypal.android.p2pmobile |
| Venmo | US | venmo.com | https://www.wikidata.org/wiki/Q24839341<br>https://play.google.com/store/apps/details?id=com.venmo<br>https://apps.apple.com/us/app/id351727428 |
| Zelle | US | zelle.com, zellepay.com | https://www.wikidata.org/wiki/Q22907300<br>https://www.earlywarning.com/<br>https://www.chase.com/personal/zelle |
| Cash App | US | cash.app, squareup.com | https://www.wikidata.org/wiki/Q55633750<br>https://play.google.com/store/apps/details?id=com.squareup.cash<br>https://cash.app/help/us/en-us/3127-keep-your-account-safe-on-cash-app |
| USPS | US | usps.com, usps.gov | https://www.wikidata.org/wiki/Q668687<br>https://play.google.com/store/apps/details?id=com.usps.app |
| UPS | US | ups.com | https://www.wikidata.org/wiki/Q155026<br>https://play.google.com/store/apps/details?id=com.ups.mobile.android |
| FedEx | US | fedex.com | https://www.wikidata.org/wiki/Q459477<br>https://play.google.com/store/apps/details?id=com.fedex.ida.android |
| DHL | US | dhl.com | https://www.wikidata.org/wiki/Q489815<br>https://play.google.com/store/apps/details?id=com.dhl.exp.dhlmobile |
| Amazon | US | amazon.com | https://www.wikidata.org/wiki/Q3884<br>https://play.google.com/store/apps/details?id=com.amazon.mShop.android.shopping |
| Walmart | US | walmart.com | https://www.wikidata.org/wiki/Q483551<br>https://play.google.com/store/apps/details?id=com.walmart.android<br>https://apps.apple.com/us/app/id338137227 |
| Costco | US | costco.com | https://www.wikidata.org/wiki/Q715583<br>https://play.google.com/store/apps/details?id=com.costco.app.android<br>https://apps.apple.com/us/app/id535509415 |
| IRS | US | irs.gov | https://www.wikidata.org/wiki/Q973587<br>https://play.google.com/store/apps/details?id=gov.irs |
| Social Security Administration | US | ssa.gov | https://www.wikidata.org/wiki/Q2824618<br>https://www.usa.gov/agencies/social-security-administration<br>https://play.google.com/store/apps/details?id=gov.ssa.mkwr |
| Medicare | US | medicare.gov, cms.gov | https://www.wikidata.org/wiki/Q559392<br>https://play.google.com/store/apps/details?id=gov.medicare.coverage<br>https://www.wikidata.org/wiki/Q5060058<br>https://www.medicare.gov/ |
| USCIS | US | uscis.gov, dhs.gov | https://www.wikidata.org/wiki/Q2097315<br>https://play.google.com/store/apps/details?id=com.myuscismobileapp<br>https://www.wikidata.org/wiki/Q11231 |
| E-ZPass New York | US | e-zpassny.com | https://www.thruway.ny.gov/<br>https://play.google.com/store/apps/details?id=com.conduent.ezpass |
| New Jersey E-ZPass | US | ezpassnj.com | https://www.njta.gov/<br>https://play.google.com/store/apps/details?id=com.conduent.ezpassnj |
| SunPass | US | sunpass.com | https://www.wikidata.org/wiki/Q7638154<br>https://www.floridasturnpike.com/<br>https://www.fdot.gov/<br>https://play.google.com/store/apps/details?id=com.Sunpass.Sunpass_Android |
| Apple | US | apple.com | https://www.wikidata.org/wiki/Q312<br>https://play.google.com/store/apps/details?id=com.apple.android.music |
| Microsoft | US | microsoft.com | https://www.wikidata.org/wiki/Q2283<br>https://play.google.com/store/apps/details?id=com.microsoft.office.outlook |
| Google | US | google.com | https://www.wikidata.org/wiki/Q9366<br>https://play.google.com/store/apps/details?id=com.google.android.gm |
| Netflix | US | netflix.com | https://www.wikidata.org/wiki/Q907311<br>https://play.google.com/store/apps/details?id=com.netflix.mediaclient |
| Facebook | US | facebook.com, fb.com, meta.com | https://www.wikidata.org/wiki/Q355<br>https://play.google.com/store/apps/details?id=com.facebook.katana<br>https://www.facebook.com/help/1634546593478660<br>https://www.wikidata.org/wiki/Q380 |
| Instagram | US | instagram.com, meta.com | https://www.wikidata.org/wiki/Q209330<br>https://play.google.com/store/apps/details?id=com.instagram.android<br>https://apps.apple.com/us/app/id389801252<br>https://www.facebook.com/help/1634546593478660 |
| WhatsApp | US | whatsapp.com | https://www.wikidata.org/wiki/Q1049511<br>https://play.google.com/store/apps/details?id=com.whatsapp |
| AT&T | US | att.com | https://www.wikidata.org/wiki/Q35476<br>https://play.google.com/store/apps/details?id=com.att.myWireless<br>https://apps.apple.com/us/app/id309172177 |
| Verizon | US | verizon.com, verizonwireless.com | https://www.wikidata.org/wiki/Q467752<br>https://play.google.com/store/apps/details?id=com.vzw.hss.myverizon<br>https://apps.apple.com/us/app/id1110855592 |
| T-Mobile | US | t-mobile.com | https://www.wikidata.org/wiki/Q3511885<br>https://play.google.com/store/apps/details?id=com.tmobile.tuesdays |
| Spectrum | US | spectrum.com, spectrum.net, charter.com | https://www.wikidata.org/wiki/Q2961234<br>https://www.wikidata.org/wiki/Q7805197<br>https://play.google.com/store/apps/details?id=com.brighthouse.mybhn<br>https://play.google.com/store/apps/details?id=com.charter.university |
| Coinbase | US | coinbase.com | https://www.wikidata.org/wiki/Q16972754<br>https://play.google.com/store/apps/details?id=com.coinbase.android |
| Western Union | US | westernunion.com | https://www.wikidata.org/wiki/Q861042<br>https://play.google.com/store/apps/details?id=com.westernunion.android.mtapp |
| MoneyGram | US | moneygram.com | https://www.wikidata.org/wiki/Q1944412<br>https://play.google.com/store/apps/details?id=com.gpshopper.moneygram |
| Remitly | US | remitly.com | https://www.wikidata.org/wiki/Q65073425<br>https://play.google.com/store/apps/details?id=com.remitly.androidapp |
| Ria Money Transfer | US | riamoneytransfer.com | https://www.wikidata.org/wiki/Q18643673<br>https://play.google.com/store/apps/details?id=com.ria.moneytransfer<br>https://apps.apple.com/us/app/id1065921908 |
| Banreservas | DO | banreservas.com | https://sb.gob.do/supervisados/entidades-de-intermediacion-financiera/banreservas/<br>https://play.google.com/store/apps/details?id=com.banreservas.tubancoappmobile<br>https://www.wikidata.org/wiki/Q5717780 |
| Banco Popular Dominicano | DO | popularenlinea.com | https://sb.gob.do/supervisados/entidades-de-intermediacion-financiera/banco-popular/<br>https://play.google.com/store/apps/details?id=com.popular.app.android<br>https://www.wikidata.org/wiki/Q121743571 |
| Banco BHD | DO | bhd.com.do, bhdleon.com.do | https://sb.gob.do/supervisados/entidades-de-intermediacion-financiera/banco-bhd/<br>https://play.google.com/store/apps/details?id=com.artech.infocorp_bhd.bhd<br>https://apps.apple.com/do/app/id736887202 |
| Scotiabank Republica Dominicana | DO | scotiabank.com | https://sb.gob.do/supervisados/entidades-de-intermediacion-financiera/scotiabank/<br>https://play.google.com/store/apps/details?id=com.scotiabank.cca.mobile<br>https://www.wikidata.org/wiki/Q451476 |
| APAP (Asociacion Popular de Ahorros y Prestamos) | DO | apap.com.do | https://sb.gob.do/supervisados/entidades-de-intermediacion-financiera/asociacion-popular/<br>https://play.google.com/store/apps/details?id=com.apapmovilprod |
| Banco Santa Cruz | DO | bsc.com.do | https://sb.gob.do/supervisados/entidades-de-intermediacion-financiera/banco-santa-cruz/<br>https://play.google.com/store/apps/details?id=dom.com.santacruz |
| Banesco Republica Dominicana | DO | banesco.com.do, banesco.com | https://sb.gob.do/supervisados/entidades-de-intermediacion-financiera/banesco/<br>https://play.google.com/store/apps/details?id=com.banesco.banescomovilRD<br>https://www.wikidata.org/wiki/Q4854841 |
| Banco Promerica Republica Dominicana | DO | promerica.com.do | https://sb.gob.do/supervisados/entidades-de-intermediacion-financiera/banco-promerica/<br>https://play.google.com/store/apps/details?id=dom.com.promerica.MobileApp |
| Asociacion Cibao de Ahorros y Prestamos | DO | cibao.com.do | https://sb.gob.do/supervisados/entidades-de-intermediacion-financiera/asociacion-cibao/<br>https://play.google.com/store/apps/details?id=dom.com.bankingly.DO_AsociacionCibao |
| Claro Republica Dominicana | DO | claro.com.do | https://www.wikidata.org/wiki/Q5127729<br>https://play.google.com/store/apps/details?id=com.clarord.miclaro |
| Altice Dominicana | DO | altice.com.do | https://www.wikidata.org/wiki/Q7841281<br>https://play.google.com/store/apps/details?id=com.hottricom.tricom.tricom<br>https://apps.apple.com/us/app/id1082348623 |
| Viva (Republica Dominicana) | DO | viva.com.do | https://www.wikidata.org/wiki/Q7842089<br>https://play.google.com/store/apps/details?id=com.viva.mobile |
| Edesur Dominicana | DO | edesur.com.do | https://mem.gob.do/<br>https://play.google.com/store/apps/details?id=com.edesur |
| Edenorte Dominicana | DO | edenorte.com.do | https://mem.gob.do/<br>https://play.google.com/store/apps/details?id=com.edenorte.app<br>https://apps.apple.com/us/app/id6754388951 |
| Edeeste | DO | edeeste.com.do | https://mem.gob.do/<br>https://play.google.com/store/apps/details?id=es.indra.VMOEdeEste<br>https://apps.apple.com/us/app/id1556059186 |
| DGII | DO | dgii.gov.do | https://www.hacienda.gob.do/<br>https://play.google.com/store/apps/details?id=gov.dgii.dgiimovil |
| Caribe Express | DO | caribeexpress.com.do | https://play.google.com/store/apps/details?id=com.caribeexpress.CaribeExpressMobApp<br>https://apps.apple.com/do/app/id1499149901<br>https://sb.gob.do/supervisados/entidades-de-intermediacion-cambiaria/caribe-express/ |
| Vimenca | DO | bancovimenca.com, vimencawu.com.do | https://sb.gob.do/supervisados/entidades-de-intermediacion-financiera/banco-vimenca/<br>https://play.google.com/store/apps/details?id=com.sii.vimenca<br>https://play.google.com/store/apps/details?id=com.vimenca.vimenca_app<br>https://www.westernunion.com/us/es/send-money-to-dominican-republic.html |

## Second check (2026-12-07)

Addresses first confirmed by only one source were checked again. Added (two independent sources):

| Address | Company | Sources |
|---|---|---|
| tdbank.com | TD Bank | Wikidata Q7669891; TD Bank (US) app developer site |
| discovercard.com | Discover | discover.com links; Discover Mobile app developer site |
| pncbank.com | PNC | Wikidata Q38928; PNC SEC filing (2001) |
| wf.com | Wells Fargo | Wells Fargo Mobile app developer site; wellsfargo.com links; SEC filing (2013) |
| microsoftonline.com, office.com | Microsoft | Microsoft 365 URL list (learn.microsoft.com); Wikidata; App Store seller site |
| wal-mart.com | Walmart | Walmart app developer email; Walmart SEC filing (2020) |
| ezpassny.com | E-ZPass New York | Official E-ZPass NY app developer email; NY Governor's scam warning |
| wu.com | Western Union | Wikidata Q861042; Western Union SEC filing (2023) |
| bpd.com.do | Banco Popular Dominicano | Superintendencia de Bancos page; Popular app developer email |
| square.com, cash.me | Cash App | Cash App help pages 3127 and 6544; Square SEC filing (2018) |
| alticeusa.com | Altice USA (Optimum), new entry | Wikidata Q644289; Altice USA SEC filings |

Owned by Microsoft or Google but kept out on purpose, because anyone can get a free address there:
outlook.com, live.com, googlemail.com (see `FREE_EMAIL` in `brands.py`).

Not added, waiting for a decision (only one source, or none):
- facebookmail.com, metamail.com: Facebook's help page says Meta emails come from these; no second source.
- att-mail.com: two of AT&T's own pages say all AT&T emails come from it; no independent source.
- capitalonebank.com (Wikidata only), riafinancial.com (Wikidata plus a privacy notice on a hosting site),
  contactcostco.com (app developer email only).
- banreservas.com.do, vimenca.com.do: no authoritative source found.
