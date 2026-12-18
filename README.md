# WeirdFiles

Ett Windows-verktyg för att undersöka misstänkta filer och processer – när Windows Defender inte säger något men något ändå känns fel.

## Funktioner

**Processer**
- Listar alla körande processer med riskbedömning, signatur, utgivare, användare, förälder och sökväg
- Öppna filer per process (skannar systemets filhandtag, som Sysinternals Handle)
- Laddade DLL:er med signaturkontroll och varning för möjlig DLL-kapning
- Nätverksanslutningar per process
- Föräldrakedja och processträd – se vem som startade vad
- Avsluta process, öppna filplats, HTML-rapport

**Filanalys**
- Dra och släpp en fil eller mapp (fungerar även när programmet körs som administratör), eller Ctrl+V på en kopierad fil
- Visar vilka processer som använder filen (Restart Manager + filhandtag + laddade moduler)
- MD5/SHA1/SHA256, filtyp utifrån innehåll, PE-analys (arkitektur, .NET, sektioner, entropi, packare)
- Makron i Office-dokument, JavaScript/Launch i PDF, misstänkta genvägar och skript
- Dolda dataströmmar (ADS) och var filen laddades ner ifrån (Zone.Identifier)
- Valfri VirusTotal-uppslagning – endast hashen skickas, aldrig filen

**Nätverk**
- Alla TCP/UDP-anslutningar med process, riktning (in/ut), domännamn (omvänd DNS)
- Valfritt land, stad och organisation/ASN via ip-api.com
- Standardvy: utgående anslutningar till internet

## Kontroller som görs

- Authenticode-signatur – inbäddad, via Windows säkerhetskataloger och Store/MSIX-paket
- Ogiltig, manipulerad, utgången eller ej betrodd signatur
- Systemnamn i fel mapp (t.ex. `svchost.exe` utanför System32)
- Namn som liknar systemfiler (`svch0st.exe`, `scvhost.exe`, kyrilliska tecken)
- Dubbla filändelser (`faktura.pdf.exe`), dolda Unicode-tecken (RLO), program förklädda som bilder
- Misstänkta platser: Temp, Public, papperskorgen, AppData, ovanliga Windows-mappar
- Ovanliga föräldraprocesser (t.ex. Word eller webbläsare som startar PowerShell)
- Misstänkta kommandorader: kodad PowerShell, nedladdning, Invoke-Expression, certutil/bitsadmin/mshta/regsvr32-trick, avstängning av Defender, radering av skuggkopior
- Autostart: Run-nycklar, autostartmappar, schemalagda uppgifter, tjänster
- Omdöpta systemverktyg och filer som påstår sig vara från Microsoft utan Microsoft-signatur
- Program som körs fast filen raderats från disken

Varje fynd ger poäng (HÖG 40, MEDEL 15, LÅG 5, INFO 0) och summan avgör färgen. Ett fynd betyder inte automatiskt att något är skadligt, och inga fynd är ingen garanti – kombinera signatur, plats, föräldraprocess och VirusTotal.

## Krav

- Windows 10/11 x64
- [.NET 8 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/8.0)
- Administratörsrättigheter (programmet begär det vid start) för full insyn i alla processer

## Ladda ner

Färdig `WeirdFiles.exe` finns under [Releases](../../releases).

## Bygga själv

```powershell
dotnet publish WeirdFiles -c Release -p:PublishSingleFile=true -o dist
```

## Inställningar

VirusTotal API-nyckel och val för geolokalisering sparas i `%APPDATA%\WeirdFiles\settings.json`.
