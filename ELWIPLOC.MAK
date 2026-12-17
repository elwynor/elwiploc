###############################################################################
#####                 This makefile generates ELWIPLOC.DLL                #####
###############################################################################
!include $(WGDEV)\src\gcrules.mak

     PARSEOPTS = $(PARSEOPTS) -I. -DIS30 -DIPSWITCH

DEFILE =

VIRFILES =

!if $(OS) == WNT
DLLLIB = $(DLLLIB) wgserver.lib galgsbl.lib galtcpip.lib galdns.lib galhttp.lib
MATHDLL =
DEFILE = 
!endif

!if $(OS) == WG2
DLLLIB = $(DLLLIB) wgserver.lib galgsbl.lib galtcpip.lib galdns.lib galhttp.lib $(BORLAND)\lib\mathh.lib ${DOSEXT}\bc4\lib\phapi.lib
MATHDLL = $(DOSEXT)\bc4\lib\fpdmy
DEFILE = $(WGLIBDIR)\mathdef.def
!endif

!if $(OS) == WNT
OBJFILES = \
     ${TEMPDIR}\cJSON.obj \
     ${TEMPDIR}\elwiploc.obj 
!endif

!if $(OS) == WG2
OBJFILES = \
     ${TEMPDIR}\cJSON.obj \
     ${TEMPDIR}\elwiploc.obj 
!endif

start:              \
     $(GCBUILD)     \
     elwiploc.dll

elwiploc.dll:         \
     elwiploc.h       \
     $(OBJFILES)    \
     $(DLLLIB)      \
     $(DEFILE)      \
     $(VIRFILES)
     $(LINK) $(LIBCMD) @&&|
$(PRODLL) $(OBJFILES)
$(RUNDIR)\$&
$(RUNDIR)\$&
$(DLLLIB) $(LINKDLL)
$(DEFILE)
|
