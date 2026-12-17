<pre>

   ________                 __                 __  _
  /  _/ _ \_______ ________/ /  ___  _______ _/ /_(_)__  ___
 _/ // ___/___/ _ `(_-<___/ /__/ _ \/ __/ _ `/ __/ / _ \/ _ \
/___/_/       \_,_/___/  /____/\___/\__/\_,_/\__/_/\___/_//_/

                    version 0.2.3
       Copyright (c) 2026 Elwynor Technologies
</pre>

## WHAT IS IP-AS-LOCATION?

 IP-as-Location fills in the location field of users who connect over TCP/IP,
 so an Internet BBS can show where callers are without asking them for an
 address. It looks up the caller's IP address with the ipstack.com service and
 shows the city and region. If the lookup fails, it shows the IP address.

## COMMANDS

 /iploc lists the users online with their location.

## INSTALLATION AND CONFIGURATION

 IP-as-Location needs the HTTP Client (GALHTTP), and GALSSL if the lookup
 address is https.
 The Worldgroup 3.2 archive includes both. GALSSL also needs the Microsoft
 Visual C++ Redistributable (x86). If you have the older ELWHTTP module,
 remove it first.

 Unzip the archive to your BBS directory, add the module to your menu,
 configure the MSG file and start the BBS. Sign up at www.ipstack.com and put
 your API key in IPSAPIKY. The other options control the lookup (LOC8IP,
 DNSIP), the text shown for NAT addresses (NATLINE, NATLINE2), whether the
 location is cleared at logoff (BLANKLOC), what to ask users who do not connect
 over TCP/IP (ASKNONIP, ASKIFFUL, MINLEN, MAXPFNLV), and who is exempt
 (IPLXKEY, XMASTER).

## MODULE HISTORY

 IP-as-Location was written by Rick Hadsall of Elwynor Technologies in 2021
 for Worldgroup 3.2 and higher, and later ported to The Major BBS v10.

## LICENSE

 This project is licensed under the AGPL v3. Please see the LICENSE file for 
 more details.

 cJSON, included in this project, is Copyright (c) 2009-2017 Dave Gamble and
 cJSON contributors, under the MIT license in cJSON.c and cJSON.h.

## CONTRIBUTING

 We welcome contributions from the community. By contributing, you agree to the
 terms outlined in the CONTRIBUTING file.

## COMPILATION

 This is a Worldgroup 3.2 / Major BBS v10 module. It's compiled using Borland
 C/C++ 5.0 for Worldgroup 3.2. If you have a working Worldgroup 3.2 development
 kit, a simple "make -f ELWIPLOC" should do it! For Major BBS v10, import this
 project folder in the isv/ subtree of Visual Studio 2026, right click the
 project name and choose build! When ready to build for "release", ensure you
 are building for release.

## PACKING UP

 The DIST folder includes all of the items that should be packaged up in a 
 ELWIPLOC.ZIP. When unzipped in a Worldgroup 3.2 or Major BBS V10 installation 
 folder, it "installs" the module.
