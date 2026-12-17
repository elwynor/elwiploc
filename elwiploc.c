/*****************************************************************************
 *                                                                           *
 *    IP-as-Location                                                v0.2.3   *
 *                                                                           *
 *    Puts the IP address, or the place it resolves to, in the location      *
 *    field of users who connect over TCP/IP.                                *
 *                                                                           *
 *    Initial development: Rick Hadsall, January 30, 2021                    *
 *    v0.2: ipstack REST lookup of city, state and country (February 2021)   *
 *    v0.21: NAT addresses get a configurable string (March 28, 2021)        *
 *                                                                           *
 * Copyright (C) 2021-2026 Rick Hadsall.  All Rights Reserved.               *
 *                                                                           *
 * This program is free software: you can redistribute it and/or modify      *
 * it under the terms of the GNU Affero General Public License as published  *
 * by the Free Software Foundation, either version 3 of the License, or      *
 * (at your option) any later version.                                       *
 *                                                                           *
 * This program is distributed in the hope that it will be useful,           *
 * but WITHOUT ANY WARRANTY; without even the implied warranty of            *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the              *
 * GNU Affero General Public License for more details.                       *
 *                                                                           *
 * You should have received a copy of the GNU Affero General Public License  *
 * along with this program. If not, see <https://www.gnu.org/licenses/>.     *
 *                                                                           *
 ****************************************************************************/

#include "gcomm.h"
#include "majorbbs.h"
#include "elwiploc.h"
#include "dns.h"
#include "tcpip.h"
#include "http.h"
#include "cJSON.h"

/* function declarations */
GBOOL iplocLogon(VOID);
GBOOL iplocLogoff(VOID);
VOID iplocHangup(VOID);
VOID iplocShutdown(VOID);
static GBOOL iplocMain(VOID);

VOID iplocLog(CHAR *str);
VOID updateKick(VOID);
INT iplocGlobal(VOID);
CHAR *getIP(VOID);
VOID EXPORT getIPAddr(INT usrnum,CHAR *ipBuffer);
GBOOL isProfane(VOID);
GBOOL isValidInput(VOID);
INT isNumeric(CHAR *str);
#define IPADDRSZ 46                /* room for an IPv6 address (45) + NUL  */
GBOOL isTCPIPUser(VOID);
VOID showOnlineUsers(VOID);
GBOOL isTCPIPChannel(INT chan);
VOID EXPORT queryAPI(INT chan);
VOID httpCallback(struct URL *url);
VOID iplocEnd(VOID);

//VOID testHtmlGet(VOID);

#define VERSION "0.2.3"

static INT iplocstt;          /* module state                         */
struct module iploc={         /* module interface block               */
     "",                      /*    name used to refer to this module */
     iplocLogon,              /*    user logon supplemental routine   */
     iplocMain,               /*    input routine if selected         */
     NULL,                    /*    status-input routine if selected  */
     NULL,                    /*    "injoth" routine for this module  */
     iplocLogoff,             /*    user logoff supplemental routine  */
     iplocHangup,             /*    hangup (lost carrier) routine     */
     NULL,                    /*    midnight cleanup routine          */
     NULL,                    /*    delete-account routine            */
     iplocShutdown            /*    finish-up (sys shutdown) routine  */
};


/* login routine input states */
#define STARTSTATE 0;         /* First logging in                     */
#define PARSEINPUT 1;         /* Parse what they type in              */

/* Level 3 CNF Options */
CHAR *iplocact,               /* Activation Code                      */
     *iplocxkey,              /* Functionality Exemption Key          */
     *ipsapiky;               /* IPstack.com API Key                  */

/* Level 4 CNF Options */
static GBOOL xmaster,         /* Do we also exempt MASTER key holders */
             asknonip,        /* Ask non-IP users for their location? */
             askifful,        /* Ask non-IP if city/state not blank?  */
             blankloc,        /* Blank location field at logoff?      */
             loc8ip,          /* Try to locate IP address?            */
             dnsip;           /* Try to lookup DNS name for IP?       */
static INT   minlen,          /* Minimum length of Location string    */
             maxpfnlv;        /* Maximum profanity level of Loc str   */
static CHAR *ipsbase,         /* Base URL for IPStack                 */
            *ipsquery,        /* Query String for IPStack URL         */
            *natline,         /* City string shown for NATted IPs     */
            *natline2;        /* Country string shown for NATted IPs  */
/* end CNF options */

//static GBOOL vircomtcp,       /* Are we using Vircom?                 */
//             gcommtcp;        /* Are we using Galacticomm ICO/TCP?    */

static HMCVFILE iplocmsg;     /* file variable for elwiploc.msg       */

/* Each lookup gets its own heap-allocated URL struct, tracked per channel.   */
/* It must NOT live in the VDA: the VDA is one shared block per user, and the */
/* HTTP client and other modules overwrote the request while it was pending.  */
static struct URL *iplocurl[MAXNTERM];  /* in-flight lookup per channel       */

// IPStack Response Struct
//
// IPStack errors reply with { "success":false, "error":{ "code": ###, "type": "something_like_this","info":"Full description"}
// Errors:
// 404 - not found
// 101 - missing access key, invalid access key
// 102 - inactive user
// 103 - invalid API function
// 104 - usage limit reached
// 105 - function access restricted
// 106 - https access restricted
// 301 - invalid fields
// 302 - too many IPs at once
// 303 - batch not supported by plan
//
// 
struct IPSTACK_ERROR {        /* this is the sub-doc "error": {}; success: false is equal to that "error" parameter */
	SHORT code;                 /* see codes above                      */
	CHAR  type[50];             /* type - like missing_access_key       */
	CHAR  info[255];	          /* desc - "You have not ..."            */
};

struct IPSTACK_RESPONSE {
	CHAR ip[IPADDRSZ];          /* IP address as passed                 */
	CHAR hostname[255];         /* DNS hostname of the IP or "null"     */
	CHAR country_code[3];       /* 2 character country code, or "null"  */
	CHAR country_name[100];     /* Country name, or "null"              */
	CHAR region_code[10];       /* Region code, or "null" (e.g., "NC")  */
	CHAR region_name[100];      /* Region name, or "null"               */
	CHAR city[100];             /* City name, or "null"                 */
	CHAR zip[20];               /* ZIP associated with the IP, or "null"*/
};

/* channel record (logged in channels) */
INT channellookups[MAXNTERM];
static time_t holduntil=0;      /* API refused us (quota/key): no lookups until this time */
#define HOLDSECS (30*60)         /* then one caller probes it again */
INT iplocretry[MAXNTERM];   /* rate-limit retries used by this channel */
#define MAXRETRY 3

VOID EXPORT init__elwiploc(VOID)
{
  INT i;
  
  /* open message file */
  iplocmsg=opnmsg("elwiploc.mcv"); /* message file */
 
  // register module 
  stzcpy(iploc.descrp,gmdnam("ELWIPLOC.MDF"),MNMSIZ);
  iplocstt=register_module(&iploc);

  /* setup variables tied to CNF options */
  iplocxkey=stgopt(IPLXKEY);
  ipsapiky=stgopt(IPSAPIKY);
  xmaster =ynopt(XMASTER);
  asknonip=ynopt(ASKNONIP);
  askifful=ynopt(ASKIFFUL);
  blankloc=ynopt(BLANKLOC);
  loc8ip  =ynopt(LOC8IP);
  dnsip   =ynopt(DNSIP);  
  minlen  =numopt(MINLEN,0,29);
  maxpfnlv=numopt(MAXPFNLV,0,3);
  ipsbase =stgopt(IPSBASE);
  ipsquery=stgopt(IPSQUERY);
  natline =stgopt(NATLINE);
  natline2=stgopt(NATLINE2);
  
  /* register the /iploc global command */
  globalcmd(iplocGlobal);

  /* setup channellookups array with blanks */  
  for (i=0;i < nterms; i++) { channellookups[i]=0; iplocurl[i]=NULL; }
  
  rtkick(5,updateKick);
  
  shocst(spr("ELW IP-as-Location v%s BETA", VERSION), "(C) Copyright 2025 Elwynor - www.elwynor.com");
  // end initialization routine
}


// Utility Functions

/* returns the IP address of the current usrnum, or "0.0.0.0" if none */
CHAR EXPORT *getIP(VOID) {
  static INT whichVar=-1;
  
  if (whichVar == -1) whichVar=findtvar("TCP_IP"); // Vircom Major TCP/IP
  if (whichVar == -1) whichVar=findtvar("IP_CLIENT"); // Galacticomm ICO
  if (whichVar > -1) return((*(txtvars[whichVar].varrou))());
  else return("0.0.0.0"); // make it consistent with other return values for no IP

}

/* returns the IP address of the specified channel, or "" if none */
VOID EXPORT getIPAddr(INT which_usrnum,CHAR *ipBuffer)
{
    CHAR ipBuf[32];
    INT portNumber;
	  HMODULE hMod;
    typedef GBOOL (*PFUNC)(INT,CHAR *,INT *);
    static GBOOL init=FALSE;
    static PFUNC pfunc;

    *ipBuffer='\0';
    if (!isTCPIPChannel(which_usrnum)) return; //return(ipBuffer);
    if (!init) {
         init=TRUE;
         if ((hMod=GetModuleHandle("GALTCPIP.DLL")) != NULL) {
              pfunc=(PFUNC)GetProcAddress(hMod,"_getTCPConnectInfo");
         }
         else {
              pfunc=NULL;
         }
    }
    if (pfunc != NULL) {
         if (pfunc(which_usrnum,ipBuf,&portNumber) == TRUE) {
		       //sprintf(ipBuffer,"%s:%d",ipBuf,portNumber);
		       stlcpy(ipBuffer, ipBuf, IPADDRSZ);
         } 
    }
    //return(ipBuffer);
}

GBOOL EXPORT isProfane(VOID) {
	return (profan(input) > maxpfnlv);
}

/* returns TRUE if the input is okay, FALSE if it isn't! */
GBOOL EXPORT isValidInput(VOID) {
  if (strlen(input) < (size_t)minlen) return FALSE;
  if (strlen(input) > (size_t)NADSIZ) return FALSE;
  if (isProfane())            return FALSE;
 
  return TRUE;	
}

// check if a string is a number
INT EXPORT isNumeric(CHAR *str)
{
  INT i, iReturn=1;
  for (i=0; i < (INT)strlen(str); i++)
    if (!isdigit(str[i])) iReturn=0;
  
  return(iReturn);
}

GBOOL EXPORT isTCPIPUser(VOID) {
	//return (!sameas(getIP(),"NONE           \0") && !sameas(getIP(),"0.0.0.0") && !sameas(getIP(),""));
	return isTCPIPChannel(usrnum);
}

GBOOL EXPORT isTCPIPChannel(INT chan) {	
	return (sameto("TCP",grtsub[grpnum[chan]]));
}

// list the users online - mainly to test
VOID EXPORT showOnlineUsers(VOID) {
	 INT count;

   setmbk(iplocmsg);
   prfmsg(UONHDR);
   for (count = 0; count < nterms; count++) {
      usaptr=uacoff(count);
      usrptr=usroff(count);
      switch(usrptr->usrcls) {
	      case SUPLON:
	      case SUPLOF:
	      case ACTUSR:
	        prfmsg(UONLIN,count,usaptr->userid,usaptr->usrad3);
	        break;
	      default:
	        break;
      }
   }
   prfmsg(UONFTR);
   usaptr=uacoff(usrnum);
   usrptr=usroff(usrnum);
   outprf(usrnum);
   rstmbk();
}

// /iploc global command
INT EXPORT iplocGlobal(VOID)
{
	if (sameas(margv[0],"/iploc")) {
		showOnlineUsers();
	  clrprf();
	  return(1);
	}
	return(0);
}

// rtkick routine to execute delayed queryip for a logging in user, post login
VOID EXPORT updateKick(VOID) 
{
    INT i;
    INT saved;

    for (i = 0; i < nterms; i++) {
        if ((channellookups[i] == 1) && (usroff(i)->usrcls == ACTUSR)) {
            channellookups[i] = 2;      // before the call: it may finish at once
            saved = usrnum;
            curusr(i);
            queryAPI(i);
            curusr(saved);              // put the caller's user back
        }
        else if (channellookups[i] == 3) {
            channellookups[i] = 0;      // lookup finished, good or bad
        }
    }

    rtkick(5, updateKick);
}

// Module Interface Block functions

/* iplocLogon - user logon method - this is the main method of the module                     */
GBOOL EXPORT iplocLogon(VOID)
{
  
   // check to see if they're exempt from this module's functionality
   if (haskey(iplocxkey) && !(usrptr->flags&MASTER)) { return(0); }   
   if (usrptr->flags&MASTER && xmaster) { return(0); }

 	 outprf(usrnum);
 	 clrprf();
      
   // check to see if they're coming in with a TCP/IP address or not
   if (isTCPIPChannel(usrnum)) {   // User is on a TCP/IP channel

 	 	 // do we try to locate the IP's location?
     iplocretry[usrnum]=0;
     if (loc8ip || dnsip) channellookups[usrnum]=1; // was queryAPI(); but we need to delay it until after the user is logged in
     else stlcpy(usaptr->usrad3,getIP(),NADSIZ);
   	 return(0);

  } else {
   	 if (asknonip) {
   	 	 // Check if we should prompt - if the location field is blank, or filled-in but set to ask anyway
   	 	 if ( sameas(skpwht(usaptr->usrad3),skpwht("\0")) ||  ( (!sameas(skpwht(usaptr->usrad3),skpwht("\0"))) && (askifful) ) ) { // if it's blank, or if not blank and we've configured to ask anyway

   	 	 	 switch (usrptr->substt) {
   	 	 	 	 case 0:
   	 	 	 	 	 setmbk(iplocmsg);
   	 	 	 	 	 prfmsg(LOGINLOC,usaptr->userid,minlen,NADSIZ); 
   	 	 	 	 	 outprf(usrnum);
   	 	 	 	 	 rstmbk();
   	 	 	 	 	 usrptr->substt=1;
   	 	 	 	 	 return(1);
   	 	 	 	 case 1:
   	 	 	 	 	 rstrin(); // restore full string
   	 	 	 	 	 if (isValidInput()) {
      	 	 	 	 stlcpy(usaptr->usrad3,input,NADSIZ); // update the user's location field   	 	 	 	 	 	
   	 	 	 	 	 } else {
   	 	 	 	 	 	 setmbk(iplocmsg);
   	 	 	 	 	 	 prfmsg((isProfane()?TRYCLEAN:TRYAGAIN),minlen,NADSIZ);
   	 	 	 	 	 	 outprf(usrnum);
   	 	 	 	 	 	 rstmbk();
   	 	 	 	 	 	 return(1);
   	 	 	 	 	 }
   	 	 	 }   	 	 	 
 	 	 	 	 usrptr->substt=0;
 	 	 	 	 return(0);
   	 	 } else {
   	 	 	 // We don't ask users to input in this scenario
   	 	 	 return(0);
   	 	 }
   	 } else {       
       return(0); // we don't ask, so move on     
     }   	 

  }  	   
   
}

/* iplocLogoff(void) - default module logoff method               */
/* If we set BLANKLOC to true, clear the user's location field    */
GBOOL EXPORT iplocLogoff(VOID)
{
  if (blankloc && isTCPIPChannel(usrnum)) {
  	stlcpy(usaptr->usrad2,"\0",NADSIZ);
  	stlcpy(usaptr->usrad3,"\0",NADSIZ);
  	stlcpy(usaptr->usrad4,"\0",NADSIZ);
  }
  channellookups[usrnum]=0;
  return(0);
}

/* iplocHangup(void) - default module hangup method               */
/* If we set BLANKLOC to true, clear the user's location field    */
VOID EXPORT iplocHangup(VOID)
{
  if (blankloc && isTCPIPChannel(usrnum)) {
  	stlcpy(usaptr->usrad2,"\0",NADSIZ);
  	stlcpy(usaptr->usrad3,"\0",NADSIZ);
  	stlcpy(usaptr->usrad4,"\0",NADSIZ);
  }
  channellookups[usrnum]=0;
}

/* iplocShutdown(void) - bbs shutdown routine - close open files  */
VOID EXPORT iplocShutdown(VOID)
{
  clsmsg(iplocmsg);
}

/* iplocMain(void) - main input handler for the module   */
static GBOOL EXPORT iplocMain(VOID)                                     
{
  setmbk(iplocmsg);

  switch (usrptr->substt) {
    case 0:
      prfmsg(MMENU);
      usrptr->substt=1;
      break;
    case 1:
      if (sameas(margv[0],"x")) {
        prfmsg(LEAVE);
        return(0);
      }
      else if (sameas(margv[0],"?")) {
        prfmsg(MMENU);
        usrptr->substt=1;
        break;
      }
      else if (sameas(margv[0],"\0") || sameas(margv[0],"")) {
        prfmsg(SMENU);
        usrptr->substt=1;
        break;
      }
      else if (sameas(margv[0],"l")) {     /* List users online */
        showOnlineUsers();
      }
      else if (sameas(margv[0],"test")) {
      	queryAPI(usrnum);
      }
      else {                          /* Selection Invalid */
        prfmsg(NOGOOD);
        prfmsg(SMENU);
        usrptr->substt=1;
        break;
      }
      prfmsg(SMENU);
      break;
  }
  outprf(usrnum);
  return(1);
}                       

// IPStack API Call
//
// Fetches the hostname and the location of the IP Address
// 
// Free API key lets you use 500-1000 calls per day.
//
// http://api.ipstack.com/75.58.56.59?access_key=YOUR_ACCESS_KEY&format=1&hostname=1&fields=ip,hostname,country_code,country_name,region_code,region_name,city,zip
//
// ipsbase - from MSG file - http://api.ipstack.com/ - future enhancement: check for trailing slash
// ip address (formatted as /IP?)
// access key - from MSG file - formatted as access_key=AKY&
// query string - from MSG file, as is


VOID EXPORT queryAPI(
INT chan) 
{
    CHAR apiCall[HTTPMAXURLLENGTH];
    INT needed;
    CHAR ip[IPADDRSZ];

    struct URL *url;

    /* the IP is the location until a lookup says better: that covers a
       refused, failed, stalled or paused lookup alike                    */
    getIPAddr(chan, ip);
    stlcpy(uacoff(chan)->usrad2, ip, NADSIZ);
    stlcpy(uacoff(chan)->usrad3, ip, NADSIZ);
    stlcpy(uacoff(chan)->usrad4, "", NADSIZ);

    if (holduntil != 0) {
        if (time(NULL) < holduntil) {           // the API is refusing us - skip for now
            channellookups[chan]=3;
            return;
        }
        holduntil=0;                            // hold over: this caller tests the API again
        iplocLog("queryAPI(): hold over, trying the API again");
    }
    if (iplocurl[chan] != NULL) return;   // a lookup is already running

    needed = (INT)(strlen(ipsbase) + strlen(ip) + strlen("?access_key=") + strlen(ipsapiky) + 1 /* & */ + strlen(ipsquery) + 1); /* \0 */
    if (needed > (INT)sizeof(apiCall)) {
        iplocLog("queryAPI(): URL too long, skipping");
        return;
    }

    stlcpy(apiCall, ipsbase, sizeof(apiCall));      /* http://api.ipstack.com */
    stlcat(apiCall, ip, sizeof(apiCall));           /* 76.195.89.41 */
    stlcat(apiCall, "?access_key=", sizeof(apiCall));
    stlcat(apiCall, ipsapiky, sizeof(apiCall));     /* api key string */
    stlcat(apiCall, "&", sizeof(apiCall));
    stlcat(apiCall, ipsquery, sizeof(apiCall));     /* the query string from MSG file */

    
    url=(struct URL *)alczer(sizeof(struct URL));
    if (url == NULL) {
        iplocLog("queryAPI(): out of memory");
        return;
    }
    stlcpy(url->url,apiCall,sizeof(url->url));
    url->callbk=httpCallback;
    url->usrnum=(SHORT)chan;
    iplocurl[chan]=url;

    apihttp(url);       // may call httpCallback() before it returns, so
                        // url is not touched again here
}

/*
{
  "ip":"10.0.1.130",
  "hostname":null,
  "country_code":null,
  "country_name":null,
  "region_code":null,
  "region_name":null,
  "city":null,
  "zip":null
}
*/

INT EXPORT parseResponse(struct URL *url)   /* returns 1 = rate limited, retry */
{
	INT retry=0;
	cJSON *responseJSON;
	//cJSON *success;
	cJSON *error;
	//cJSON *ip;
	cJSON *hostname;
	//cJSON *country_code;
	cJSON *country_name;
	cJSON *region_code;
	//cJSON *region_name; 
	cJSON *city;
	//cJSON *zip;     
	cJSON *errortype;
	CHAR work[NADSIZ];
	struct usracc *userptr;
	CHAR ip[IPADDRSZ];

  responseJSON = cJSON_Parse(url->response.body);
  if (responseJSON != NULL) {
  	error = cJSON_GetObjectItem(responseJSON, "error"); // is this an error response?
  	if (NULL == error) {
  		//ip           = cJSON_GetObjectItem(responseJSON,"ip");
  		hostname     = cJSON_GetObjectItem(responseJSON,"hostname");
  		//country_code = cJSON_GetObjectItem(responseJSON,"country_code");
  		country_name = cJSON_GetObjectItem(responseJSON,"country_name");
  		region_code  = cJSON_GetObjectItem(responseJSON,"region_code");
  		//region_name  = cJSON_GetObjectItem(responseJSON,"region_name"); 
  		city         = cJSON_GetObjectItem(responseJSON,"city");
  		//zip          = cJSON_GetObjectItem(responseJSON,"zip");

      userptr=uacoff(url->usrnum);
      
      if ((city != NULL) && (city->valuestring != NULL) && (region_code != NULL) && (region_code->valuestring != NULL) && (loc8ip)) {
        stlcpy(work,city->valuestring,NADSIZ);
        stlcat(work,", ",NADSIZ);
        stlcat(work,region_code->valuestring,NADSIZ);
        stlcpy(userptr->usrad3,work,NADSIZ);
        getIPAddr(url->usrnum,ip);
        stlcpy(userptr->usrad2,ip,NADSIZ);
      
        if ((country_name != NULL) && (country_name->valuestring != NULL)) {
      	  stlcpy(userptr->usrad4,country_name->valuestring,NADSIZ);
        }
      } else if ((hostname != NULL) && (hostname->valuestring != NULL) && (dnsip)) {
      	stlcpy(userptr->usrad3,hostname->valuestring,NADSIZ);
        getIPAddr(url->usrnum,ip);
      	stlcpy(userptr->usrad2,ip,NADSIZ);
      } else {
      	// this could be an internal address if not an error but the fields are null
      	// we'll stick the internal IP into line 2, and use the NATLINE/NATLINE2 cnf option for line 3/4
        getIPAddr(url->usrnum,ip);
        stlcpy(userptr->usrad2,ip,NADSIZ);
        stlcpy(userptr->usrad3,natline,NADSIZ);
        stlcpy(userptr->usrad4,natline2,NADSIZ);
      }


  	} else {
  		//success      = cJSON_GetObjectItem(responseJSON,"success");
  		errortype = cJSON_GetObjectItem(error,"type");
        if ((errortype != NULL) && (errortype->valuestring != NULL) &&
            (sameas(errortype->valuestring, "rate_limit_reached"))) {
            // the API allows only so many requests per second, and two users
            // logging on together can exceed it - that is temporary, not fatal
            iplocLog("parseResponse(): rate limited by the API, will retry");
            retry=1;
        } else if (errortype != NULL) {
            shocst("ELW IP-as-Location Error", spr("%s", errortype->valuestring));
            iplocLog(spr("parseResponse(): Response contained error: %s", errortype->valuestring));
        } else {
            shocst("ELW IP-as-Location Error", "Unknown Error!");
            iplocLog("parseResponse(): Response had an error, but the error was null");
        }
        if (!retry) {
  		shocst("ELW IP-as-Location Lookups Paused","Pausing lookups for 30 minutes - check quota/MSG file config");
        iplocLog("parseResponse(): API refused the request, pausing lookups for 30 minutes.");
  		holduntil=time(NULL)+HOLDSECS;
        }
  	}
  } else {
      iplocLog("parseResponse(): JSON parse failed");
      
  }
  if (responseJSON) cJSON_Delete(responseJSON);
  return(retry);
}

// get LAST occurrence of find in str
CHAR *rstrstr(CHAR *str, CHAR *find) 
{
	CHAR *ptr=str;
	CHAR *found=NULL;
	
	while ((ptr = strstr(ptr,find)) != NULL) {
		found = ptr++;
	}
	
	return found;
}

// in real usage, you'd actually parse the chunks until it's 0 but 
// this API never returns that much
VOID EXPORT removeChunks(struct URL *url)
{
    const CHAR* stripBegin, * stripEnd;
    CHAR* json, * body;
    INT size;

    if (!url || !url->response.body) return;

    size = (INT)strlen(url->response.body) + 1;
    body = (CHAR*)malloc(size);
    if (!body) return; 
    memcpy(body, url->response.body, size);

    // find JSON object inside the chunked payload
    stripBegin = strstr(body, "{"); // get to the first brace
    stripEnd   = rstrstr(body, "}");
    if (!stripBegin || !stripEnd || stripEnd < stripBegin) {
        free(body);
        return;
    }

    // Length of JSON substring including closing brace + NUL
    size = (INT)(stripEnd - stripBegin) + 2;
    json = (CHAR*)malloc(size);
    if (!json) {
        free(body);
        return;
    }
    memcpy(json, stripBegin, size - 1);
    json[size - 1] = '\0';

    // replace url->resonse.body with de-chunked JSON
    free(url->response.body);
    url->response.body = json;

    free(body);
}

/*
static VOID EXPORT iplocLog(             /* log to logfile    /
    SHORT loglvl,                        // log entry level   /
    CHAR* logtext,                       /* log control text  /
    ...)                                 /* variables         /
{
    FILE* f;
    USHORT idate, itime;
    CHAR* c_date, * c_time;
    va_list ap;
    CHAR* logbuf;
    INT written;

    if (!logiploc) return;
    if (loglvl > loglevel) return;

    // 1. Allocate potentially large buffer on the heap, not stack
    logbuf = (CHAR*)alczer(HTTPISIZ);
    if (!logbuf) return; // if low on memory, fail safely

    // 2. Use bounded formatter
    va_start(ap, logtext);
#if defined(_MSC_VER)
    written = _vsnprintf(logbuf, HTTPISIZ, logtext, ap);
#else
    written = vsnprintf(logbuf, HTTPISIZ, logtext, ap);
#endif
    va_end(ap);

    // ensure termination even if truncated or error
    if (written < 0 || written >= (INT)HTTPISIZ) {
        logbuf[HTTPISIZ - 1] = '\0';
    }

    f = fopen("elwiploc.out", "at+");

    if (f != (FILE*)0) {
        idate = today();
        itime = now();
        c_date = (CHAR*)alczer(10);
        c_time = (CHAR*)alczer(10);
        if (c_date && c_time) {
            strcpy(c_date, ncdate(idate));
            strcpy(c_time, nctime(itime));
            fprintf(f, "[%s %s] ", c_date, c_time);
        }
        switch (loglvl) {
        case LOG_SEVERE:
            fprintf(f, "SEVERE ");
            break;
        case LOG_ERROR:
            fprintf(f, "ERROR ");
            break;
        case LOG_INFO:
            fprintf(f, "INFO ");
            break;
        case LOG_DEBUG:
            fprintf(f, "DEBUG ");
            break;
        default:
            fprintf(f, "DEFAULT ");
            break;
        }
        fprintf(f, "%s\n", logbuf);
        fclose(f);
        if (c_date) free(c_date);
        if (c_time) free(c_time);
    }

    free(logbuf);
}
*/

VOID EXPORT iplocLog(CHAR *str) 
{
#ifdef IPLOCDEBUG
	FILE *f;
  USHORT idate,itime;
  CHAR *c_date,*c_time;

	f=fopen("elwiploc.out","at+");
  
  if (f != (FILE *)0) {
    idate = today();
    itime = now();
    c_date=alczer(10);
    c_time=alczer(10);
    strcpy(c_date,ncdate(idate));
    strcpy(c_time,nctime(itime));
  	fprintf(f,"[%s %s] ",c_date,c_time);
	  fprintf(f,str);
	  fprintf(f,"\n");
	  fclose(f);
      free(c_date);
      free(c_time);
	}
#else
(VOID)str;
#endif

}

VOID EXPORT httpCallback(struct URL *url)
{
	INT chan=url->usrnum;
	INT retry=0;

	iplocLog("httpCallback() reached");
	if (url->error == 0) {
		if (strhascontent(url->response.body)) {
            if (url->response.transferencoding[0] != '\0') {
                // only dechunk if it's actually chunked
                if (sameas(url->response.transferencoding, "chunked")) {
                    removeChunks(url);
                }
            }
			retry=parseResponse(url);
		} else {
			shocst("ELWIPLOC NULL RESPONSE",spr("User %s",uacoff(chan)->userid));
		}
	} else if (url->error != HTTPERRABORT) {   // an abort is just a hang-up
		shocst("ELWIPLOC HTTP ERROR",spr("User %s Error: %d",uacoff(chan)->userid,url->error)); 
	}
	if (url->response.body != NULL) {
		free(url->response.body);
		url->response.body=NULL;
	}
	iplocurl[chan]=NULL;
	free(url);                 // we allocated it, the HTTP client is done with it
	if (retry && iplocretry[chan] < MAXRETRY) {
		iplocretry[chan]++;
		channellookups[chan]=1;    // the kicker tries again on its next pass
	} else {
		channellookups[chan]=3;    // tell the kicker we're done with this channel, good or bad
	}
}



VOID EXPORT iplocEnd(VOID) {}
