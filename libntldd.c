/*
    libntldd - builds a dependency tree of a module, with symbols

    Copyright (C) 2010 LRN

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

/*
Code is mostly written after
"An In-Depth Look into the Win32 Portable Executable File Format"
MSDN Magazine articles
*/

#include <windows.h>

#include <imagehlp.h>

#include <winnt.h>

#include "libntldd.h"

#include <string.h>
#include <stdio.h>

extern FILE *fp; // in ntldd.c

#ifdef __CYGWIN__
#define stricmp strcasecmp
#endif

/* imagehlp functions from ReactOS */
PIMAGE_NT_HEADERS RosRtlImageNtHeader(void *data)
{
    PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)data;
    PIMAGE_NT_HEADERS NtHeaders;
    PCHAR NtHeaderPtr;
    if (DosHeader->e_magic != IMAGE_DOS_SIGNATURE)
        return NULL;
    NtHeaderPtr = ((PCHAR)data) + DosHeader->e_lfanew;
    NtHeaders = (PIMAGE_NT_HEADERS)NtHeaderPtr;
    if (NtHeaders->Signature != IMAGE_NT_SIGNATURE)
        return NULL;
    return NtHeaders;
}

BOOL WINAPI MyMapAndLoad(PCSTR pszImageName, PCSTR pszDllPath, PLOADED_IMAGE pLoadedImage,
                         BOOL bDotDll, BOOL bReadOnly, BOOL bSearch)
{
    static DWORD winver = 0;
    static DWORD isWin32s = FALSE;

    CHAR szFileName[MAX_PATH];
    CHAR szDLLPath[MAX_PATH];
    LPCSTR pszOpenImageName, pszTestDLLPath;
    LPSTR pszFilePart;
    HANDLE hFile = INVALID_HANDLE_VALUE;
    HANDLE hFileMapping = NULL;
    PVOID mapping = NULL;
    PIMAGE_NT_HEADERS pNtHeader = NULL;
    DWORD iPathLen = 0;
    LPSTR pszw32scombName = "w32scomb.dll";

    szFileName[0] = 0;
    szDLLPath[0] = 0;

    if(!winver) {
        winver = GetVersion();
        isWin32s = ((winver > 0x80000000) && (LOBYTE(LOWORD(winver)) != 4));
    }

    pszOpenImageName = pszImageName;
    pszTestDLLPath = pszDllPath;
TryAgain:
    hFile = CreateFileA(pszOpenImageName,
                        GENERIC_READ | (bReadOnly ? 0 : GENERIC_WRITE),
                        FILE_SHARE_READ,
                        NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
    {
      if (!bSearch) goto Error;
        if (!iPathLen) {
SearchAgain:
            iPathLen = SearchPathA(pszTestDLLPath, pszOpenImageName, bDotDll ? ".DLL" : ".EXE",
                     sizeof(szFileName), szFileName, &pszFilePart);
            if(iPathLen && iPathLen < MAX_PATH) {
                pszOpenImageName = szFileName;
                goto TryAgain;
            }
        }
        if (isWin32s) {
            if(szDLLPath[0] == 0) {
                GetSystemDirectory(szDLLPath,MAX_PATH);
                strcat(szDLLPath,"\\WIN32S");
                pszTestDLLPath = szDLLPath;
                goto SearchAgain;
            }
            if((pszOpenImageName != pszw32scombName) &&
               (stricmp(pszImageName,"kernel32.dll") == 0 ||
                stricmp(pszImageName,"user32.dll") == 0 ||
                stricmp(pszImageName,"gdi32.dll") == 0 ||
                stricmp(pszImageName,"ntdll.dll") == 0 ||
                stricmp(pszImageName,"advapi32.dll") == 0)) {
                iPathLen = 0;
                pszOpenImageName = pszw32scombName;
                goto TryAgain;
            }
        }
        SetLastError(ERROR_FILE_NOT_FOUND);
        goto Error;
    }

    hFileMapping = CreateFileMappingA(hFile, NULL,
                                      (bReadOnly ? PAGE_READONLY : PAGE_READWRITE) /*| SEC_COMMIT*/,
                                      0, 0, NULL);
    if (!hFileMapping)
    {
        goto Error;
    }

    mapping = MapViewOfFile(hFileMapping, bReadOnly ? FILE_MAP_READ : FILE_MAP_WRITE, 0, 0, 0);
    CloseHandle(hFileMapping);
    if (!mapping)
    {
        goto Error;
    }

    if (!(pNtHeader = RosRtlImageNtHeader(mapping)))
    {
        UnmapViewOfFile(mapping);
        goto Error;
    }

    pLoadedImage->ModuleName       = LocalAlloc(LPTR,
                                               strlen(szFileName) + 1);
    if (pLoadedImage->ModuleName) strcpy(pLoadedImage->ModuleName, szFileName);
    pLoadedImage->hFile            = hFile;
    pLoadedImage->MappedAddress    = mapping;
    pLoadedImage->FileHeader       = pNtHeader;
    pLoadedImage->Sections         = (PIMAGE_SECTION_HEADER)
        ((LPBYTE) &pNtHeader->OptionalHeader +
         pNtHeader->FileHeader.SizeOfOptionalHeader);
    pLoadedImage->NumberOfSections = pNtHeader->FileHeader.NumberOfSections;
    pLoadedImage->SizeOfImage      = GetFileSize(hFile, NULL);
    pLoadedImage->Characteristics  = pNtHeader->FileHeader.Characteristics;
    pLoadedImage->LastRvaSection   = pLoadedImage->Sections;

    pLoadedImage->fSystemImage     = FALSE; /* FIXME */
    pLoadedImage->fDOSImage        = FALSE; /* FIXME */

    pLoadedImage->Links.Flink      = &pLoadedImage->Links;
    pLoadedImage->Links.Blink      = &pLoadedImage->Links;

    return TRUE;

Error:
    if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
    return FALSE;
}

BOOL WINAPI RosUnMapAndLoad(PLOADED_IMAGE pLoadedImage)
{
    LocalFree(pLoadedImage->ModuleName);
    /* FIXME: MSDN states that a new checksum is computed and stored into the file */
    if (pLoadedImage->MappedAddress) UnmapViewOfFile(pLoadedImage->MappedAddress);
    if (pLoadedImage->hFile != INVALID_HANDLE_VALUE) CloseHandle(pLoadedImage->hFile);
    return TRUE;
}
/* end of imagehlp functions from ReactOS */

typedef struct _soff_entry soff_entry;

struct _soff_entry
{
  DWORD start;
  DWORD end;
  char *off;
};

void *MapPointer (soff_entry *soffs, int soffs_len, DWORD in_ptr, int *section)
{
  int i;
  for (i = 0; i < soffs_len; i++)
    if (soffs[i].start <= in_ptr && soffs[i].end >= in_ptr)
    {
      if (section != NULL)
        *section = i;
      if (soffs[i].off)
        return soffs[i].off + in_ptr;
    }
  return NULL;
}

/*
int FindSectionID (IMAGE_OPTIONAL_HEADER *oh, DWORD address, DWORD size)
{
  int i;
  for (i = 0; i < oh->NumberOfRvaAndSizes; i++)
  {
    if (oh->DataDirectory[i].VirtualAddress == address &&
        oh->DataDirectory[i].Size == size)
      return i;
  }
  return -1;
}
*/

int FindSectionByRawData (LOADED_IMAGE *img, DWORD address)
{
  ULONG i;
  for (i = 0; i < img->NumberOfSections; i++)
  {
    DWORD start = img->Sections[i].VirtualAddress;
    DWORD end = start + img->Sections[i].SizeOfRawData;
    if (address >= start && address < end)
      return i;
  }
  return -1;
}

void ResizeArray (void **data, uint64_t *data_size, size_t sizeof_data)
{
#ifdef _MIPS_
  size_t new_size;
#else
  uint64_t new_size;
#endif
  void *new_data;
  new_size = (*data_size) > 0 ? (*data_size) * 2 : 64;
  new_data = (unsigned char *) realloc (*data, new_size * sizeof_data);
  memset (((unsigned char *) new_data) + (*data_size * sizeof_data), 0, (size_t)((new_size - (*data_size)) * sizeof_data));
  *data = new_data;
  *data_size = new_size;
}

#define ResizeDepList(ptr_deptree, ptr_deptree_size) ResizeArray ((void **) ptr_deptree, ptr_deptree_size, sizeof (struct DepTreeElement *))
#define ResizeImportList(ptr_import_list, ptr_import_list_size) ResizeArray ((void **) ptr_import_list, ptr_import_list_size, sizeof (struct ImportTableItem))
#define ResizeStack(ptr_stack, ptr_stack_size) ResizeArray ((void **) ptr_stack, ptr_stack_size, sizeof (char *))

void AddDep (struct DepTreeElement *parent, struct DepTreeElement *child)
{
  if (parent->childs_len >= parent->childs_size)
  {
    ResizeDepList (&parent->childs, &parent->childs_size);
  }
  parent->childs[parent->childs_len] = child;
  parent->childs_len += 1;
}

struct ImportTableItem *AddImport (struct DepTreeElement *self)
{
  if (self->imports_len >= self->imports_size)
  {
    ResizeImportList (&self->imports, &self->imports_size);
  }
  self->imports_len += 1;
  return &self->imports[self->imports_len - 1];
}

int FindDep (struct DepTreeElement *root, char *name, int machineType, struct DepTreeElement **result)
{
  int ret = -1;
  uint64_t i;
  if (root->flags & DEPTREE_VISITED)
  {
    return -2;
  }
  root->flags |= DEPTREE_VISITED;
  for (i = 0; i < root->childs_len; i++)
  {
    if (stricmp (root->childs[i]->module, name) == 0 && root->childs[i]->machineType == machineType)
    {
      if (result != NULL)
        *result = root->childs[i];
      root->flags &= ~DEPTREE_VISITED;
      return (root->childs[i]->flags & DEPTREE_UNRESOLVED) ? 1 : 0;
    }
  }
  for (i = 0; i < root->childs_len && ret < 0; i++)
  {
    ret = FindDep (root->childs[i], name, machineType, result);
  }
  root->flags &= ~DEPTREE_VISITED;
  return ret;
}

/* Like FindDep(), but only looks at the direct children of one module.
 * Used by the "multiple" mode, where every parent keeps its own edge to a
 * shared DLL instead of reusing the node created by some other parent. */
static int FindDirectDep (struct DepTreeElement *self, char *name, int machineType, struct DepTreeElement **result)
{
  uint64_t i;
  for (i = 0; i < self->childs_len; i++)
  {
    if (self->childs[i]->module != NULL &&
        stricmp (self->childs[i]->module, name) == 0 &&
        self->childs[i]->machineType == machineType)
    {
      if (result != NULL)
        *result = self->childs[i];
      return (self->childs[i]->flags & DEPTREE_UNRESOLVED) ? 1 : 0;
    }
  }
  return -1;
}

/* Find the first already-parsed node for a module. Repeated occurrences in
 * "multiple" mode are left as leaves, but still need the export table of the
 * original node so that imports pointing at them can be resolved. */
static struct DepTreeElement *FindProcessedDep (struct DepTreeElement *root, char *name, int machineType, struct DepTreeElement *exclude)
{
  uint64_t i;
  struct DepTreeElement *found;
  if (root == NULL || root == exclude)
    return NULL;
  if ((root->flags & DEPTREE_PROCESSED) && root->module != NULL &&
      stricmp (root->module, name) == 0 && root->machineType == machineType)
    return root;
  for (i = 0; i < root->childs_len; i++)
  {
    found = FindProcessedDep (root->childs[i], name, machineType, exclude);
    if (found != NULL)
      return found;
  }
  return NULL;
}

int BuildDepTree (BuildTreeConfig* cfg, char *name, struct DepTreeElement *root, struct DepTreeElement *self);

static struct DepTreeElement *ProcessDepName (BuildTreeConfig* cfg, char *dllname, struct DepTreeElement *root, struct DepTreeElement *self, int deep)
{
  struct DepTreeElement *child = NULL;
  int found;
  int64_t i;
  if (dllname == NULL)
    return NULL;
#if 0
  if (strlen (dllname) > 10 && strnicmp ("api-ms-win", dllname, 10) == 0)
  {
    /* TODO: find a better way to identify api stubs. Versioninfo, maybe? */
    return NULL;
  }
#endif
  /* In "multiple" mode a module already seen somewhere else still gets its
   * own edge under this parent; BuildDepTree() will turn it into a leaf. */
  if (!cfg->multiple)
  {
    for (i = (int64_t)*cfg->stack_len - 1; i >= 0; i--)
    {
      if ((*cfg->stack)[i] && stricmp ((*cfg->stack)[i], dllname) == 0)
        return NULL;
      if (i == 0)
        break;
    }
  }
  if (cfg->multiple)
    found = FindDirectDep (self, dllname, self->machineType, &child);
  else
    found = FindDep (root, dllname, self->machineType, &child);
  if (found < 0)
  {
    child = (struct DepTreeElement *) malloc (sizeof (struct DepTreeElement));
    memset (child, 0, sizeof (struct DepTreeElement));
    if (deep == 0)
    {
      child->module = strdup (dllname);
      child->machineType = self->machineType;
      AddDep (self, child);
    }
  }
  if (deep == 1 && child != NULL)
  {
    BuildDepTree (cfg, dllname, root, child);
  }
  return child;
}

struct DepTreeElement *ProcessDep (BuildTreeConfig* cfg, soff_entry *soffs, int soffs_len, DWORD name, struct DepTreeElement *root, struct DepTreeElement *self, int deep)
{
  return ProcessDepName (cfg, MapPointer (soffs, soffs_len, name, NULL), root, self, deep);
}

static void BuildNamedDeps (BuildTreeConfig *cfg, struct DepTreeElement *root, struct DepTreeElement *self, const struct DepTreeElement *parsed)
{
  int deep;
  uint64_t index;
  for (deep = 0; deep <= 1; deep++)
    for (index = 0; index < parsed->dep_names_len; index++)
      ProcessDepName (cfg, parsed->dep_names[index], root, self, deep);
}


/*
struct ExportTableItem *FindExportForward (struct DepTreeElement *self, char *dllname, char *export_name, DWORD export_ordinal)
{
  return NULL;
}
*/

int ClearDepStatus (struct DepTreeElement *self, uint64_t flags)
{
  uint64_t i;
  for (i = 0; i < self->childs_len; i++)
    ClearDepStatus (self->childs[i], flags);
  self->flags &= ~flags;
  return 0;
}

void PushStack (char ***stack, uint64_t *stack_len, uint64_t *stack_size, char *name)
{
  if (*stack_len >= *stack_size)
  {
    ResizeStack (stack, stack_size);
  }
  (*stack)[*stack_len] = strdup (name);
  (*stack_len) += 1;
}

void PopStack (char ***stack, uint64_t *stack_len, uint64_t *stack_size, char *name)
{
  (*stack)[*stack_len] = NULL;
  (*stack_len) -= 1;
}

static uint64_t thunk_data_u1_function (void *thunk_array, DWORD index, struct DepTreeElement *node)
{
  if (!node->isPE32plus)
    return (uint64_t)((IMAGE_THUNK_DATA32 *) thunk_array)[index].u1.Function;
  else
    return (uint64_t)((IMAGE_THUNK_DATA64 *) thunk_array)[index].u1.Function;
}

static void *opt_header_get_dd_entry (void *opt_header, DWORD entry_type, struct DepTreeElement *node)
{
  if (!node->isPE32plus)
    return &(((PIMAGE_OPTIONAL_HEADER32) opt_header)->DataDirectory[entry_type]);
  else
    return &(((PIMAGE_OPTIONAL_HEADER64) opt_header)->DataDirectory[entry_type]);
}

static void AddDepName (struct DepTreeElement *self, uint64_t *size, soff_entry *soffs, int soffs_len, DWORD rva)
{
  char *name = MapPointer (soffs, soffs_len, rva, NULL);
  if (name != NULL)
    PushStack (&self->dep_names, &self->dep_names_len, size, name);
}

static void BuildDepTree32or64 (LOADED_IMAGE *img, BuildTreeConfig* cfg, struct DepTreeElement *root, struct DepTreeElement *self, soff_entry *soffs, int soffs_len)
{
  IMAGE_DATA_DIRECTORY *idata;
  IMAGE_IMPORT_DESCRIPTOR *iid;
  IMAGE_EXPORT_DIRECTORY *ied;
  IMAGE_DELAYLOAD_DESCRIPTOR *idd;
  void *ith, *oith;
  void *opt_header = &img->FileHeader->OptionalHeader;
  DWORD i, j;
  uint64_t dep_names_size = 0;

  idata = opt_header_get_dd_entry (opt_header, IMAGE_DIRECTORY_ENTRY_EXPORT, self);
  if (!cfg->deps_only && idata->Size > 0 && idata->VirtualAddress != 0)
  {
    int export_section = -2;
    ied = (IMAGE_EXPORT_DIRECTORY *) MapPointer (soffs, soffs_len, idata->VirtualAddress, &export_section);
    if (ied && ied->Name != 0)
    {
      char *export_module = MapPointer (soffs, soffs_len, ied->Name, NULL);
      if (export_module != NULL)
      {
        if (self->export_module == NULL)
          self->export_module = strdup (export_module);
      }
    }
    if (ied && ied->NumberOfFunctions > 0)
    {
      DWORD *addrs, *names;
      WORD *ords;
      int section = -1;
      self->exports_len = ied->NumberOfFunctions;
      self->exports = (struct ExportTableItem *) malloc (sizeof (struct ExportTableItem) * self->exports_len);
      memset (self->exports, 0, (size_t)(sizeof (struct ExportTableItem) * self->exports_len));
      addrs = (DWORD *) MapPointer (soffs, soffs_len, (DWORD)ied->AddressOfFunctions, NULL);
      ords = (WORD *) MapPointer (soffs, soffs_len, (DWORD)ied->AddressOfNameOrdinals, NULL);
      names = (DWORD *) MapPointer (soffs, soffs_len, (DWORD)ied->AddressOfNames, NULL);
      for (i = 0; ords && i < ied->NumberOfNames; i++)
      {
        self->exports[ords[i]].ordinal = ords[i] + ied->Base;
        if (names[i] != 0)
        {
          char *s_name = (char *) MapPointer (soffs, soffs_len, names[i], NULL);
          if (s_name != NULL)
            self->exports[ords[i]].name = strdup (s_name);
        }
      }
      for (i = 0; addrs && i < ied->NumberOfFunctions; i++)
      {
        if (addrs[i] != 0)
        {
          int section_index = FindSectionByRawData (img, addrs[i]);
          if ((idata->VirtualAddress <= addrs[i]) && (idata->VirtualAddress + idata->Size > addrs[i]))
          {
            self->exports[i].address = NULL;
            self->exports[i].forward_str = strdup ((char *) MapPointer (soffs, soffs_len, addrs[i], NULL));
          }
          else
            self->exports[i].address = MapPointer (soffs, soffs_len, addrs[i], &section);
          self->exports[i].ordinal = i + ied->Base;
          self->exports[i].section_index = section_index;
          self->exports[i].address_offset = addrs[i];
        }
      }
    }
  }

  idata = opt_header_get_dd_entry (opt_header, IMAGE_DIRECTORY_ENTRY_IMPORT, self);
  if (idata->Size > 0 && idata->VirtualAddress != 0)
  {
    iid = (IMAGE_IMPORT_DESCRIPTOR *) MapPointer (soffs, soffs_len,
        idata->VirtualAddress, NULL);
    if (iid)
      for (i = 0; iid[i].Characteristics || iid[i].TimeDateStamp ||
          iid[i].ForwarderChain || iid[i].Name || iid[i].FirstThunk; i++)
      {
        struct DepTreeElement *dll;
        uint64_t impaddress;
        if (cfg->deps_only)
        {
          AddDepName (self, &dep_names_size, soffs, soffs_len, iid[i].Name);
          continue;
        }
        dll = ProcessDep (cfg, soffs, soffs_len, iid[i].Name, root, self, 0);
        if (dll == NULL)
          continue;
        ith = (void *) MapPointer (soffs, soffs_len, (DWORD)iid[i].FirstThunk, NULL);
        oith = (void *) MapPointer (soffs, soffs_len, (DWORD)iid[i].OriginalFirstThunk, NULL);
        for (j = 0; (impaddress = thunk_data_u1_function (ith, j, self)) != 0; j++)
        {
          struct ImportTableItem *imp = AddImport (self);
          if(!imp) continue;
          imp->dll = dll;
          imp->ordinal = -1;
          imp->is_delayed = 0;
          if (oith)
            imp->orig_address = thunk_data_u1_function (oith, j, self);
          else
            imp->orig_address = thunk_data_u1_function (ith, j, self);
          if (cfg->on_self)
          {
            imp->address = impaddress;
          }
          if (oith && imp->orig_address & (1 << (sizeof (DWORD) * 8 - 1)))
          {
            imp->ordinal = imp->orig_address & ~(1 << (sizeof (DWORD) * 8 - 1));
          }
          else if (oith||ith)
          {
            IMAGE_IMPORT_BY_NAME *byname = (IMAGE_IMPORT_BY_NAME *) MapPointer (soffs, soffs_len, (DWORD)imp->orig_address, NULL);
            if (byname != NULL)
              imp->name = strdup ((char *) byname->Name);
          }
        }
      }
  }

  idata = opt_header_get_dd_entry (opt_header, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, self);
  if (idata->Size > 0 && idata->VirtualAddress != 0)
  {
    idd = (IMAGE_DELAYLOAD_DESCRIPTOR *) MapPointer (soffs, soffs_len, idata->VirtualAddress, NULL);
    if (idd)
      for (i = 0; idd[i].Attributes.AllAttributes || idd[i].DllNameRVA ||
          idd[i].ModuleHandleRVA || idd[i].ImportAddressTableRVA || idd[i].ImportNameTableRVA ||
          idd[i].BoundImportAddressTableRVA || idd[i].UnloadInformationTableRVA ||
          idd[i].TimeDateStamp; i++)
      {
        struct DepTreeElement *dll;
        uint64_t impaddress;
        if (cfg->deps_only)
        {
          AddDepName (self, &dep_names_size, soffs, soffs_len, idd[i].DllNameRVA);
          continue;
        }
        dll = ProcessDep (cfg, soffs, soffs_len, idd[i].DllNameRVA, root, self, 0);
        if (dll == NULL)
          continue;
        if (idd[i].Attributes.AllAttributes & 0x00000001)
        {
          ith = (void *) MapPointer (soffs, soffs_len, idd[i].ImportAddressTableRVA, NULL);
          oith = (void *) MapPointer (soffs, soffs_len, idd[i].ImportNameTableRVA, NULL);
        }
        else
        {
          ith = (void *) idd[i].ImportAddressTableRVA;
          oith = (void *) idd[i].ImportNameTableRVA;
        }
        for (j = 0; (impaddress = thunk_data_u1_function (ith, j, self)) != 0; j++)
        {
          struct ImportTableItem *imp = AddImport (self);
          imp->dll = dll;
          imp->ordinal = -1;
          imp->is_delayed = 1;
          if (oith)
            imp->orig_address = thunk_data_u1_function (oith, j, self);
          if (cfg->on_self)
          {
            imp->address = impaddress;
          }
          if (oith && imp->orig_address & (1 << (sizeof (DWORD) * 8 - 1)))
          {
            imp->ordinal = imp->orig_address & ~(1 << (sizeof (DWORD) * 8 - 1));
          }
          else if (oith)
          {
            IMAGE_IMPORT_BY_NAME *byname = (IMAGE_IMPORT_BY_NAME *) MapPointer (soffs, soffs_len, (DWORD)imp->orig_address, NULL);
            if (byname != NULL)
              imp->name = strdup ((char *) byname->Name);
          }
        }
      }
  }

  if (cfg->deps_only)
    return;

  idata = opt_header_get_dd_entry (opt_header, IMAGE_DIRECTORY_ENTRY_IMPORT, self);
  if (idata->Size > 0 && idata->VirtualAddress != 0)
  {
    iid = (IMAGE_IMPORT_DESCRIPTOR *) MapPointer (soffs, soffs_len,
        idata->VirtualAddress, NULL);
    if (iid)
      for (i = 0; iid[i].Characteristics || iid[i].TimeDateStamp ||
          iid[i].ForwarderChain || iid[i].Name || iid[i].FirstThunk; i++)
        ProcessDep (cfg, soffs, soffs_len, iid[i].Name, root, self, 1);
  }

  idata = opt_header_get_dd_entry (opt_header, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, self);
  if (idata->Size > 0 && idata->VirtualAddress != 0)
  {
    idd = (IMAGE_DELAYLOAD_DESCRIPTOR *) MapPointer (soffs, soffs_len, idata->VirtualAddress, NULL);
    if (idd)
      for (i = 0; idd[i].Attributes.AllAttributes || idd[i].DllNameRVA ||
          idd[i].ModuleHandleRVA || idd[i].ImportAddressTableRVA || idd[i].ImportNameTableRVA ||
          idd[i].BoundImportAddressTableRVA || idd[i].UnloadInformationTableRVA ||
          idd[i].TimeDateStamp; i++)
        ProcessDep (cfg, soffs, soffs_len, idd[i].DllNameRVA, root, self, 1);
  }
}

BOOL TryMapAndLoad (PCSTR name, PCSTR path, PLOADED_IMAGE loadedImage, int requiredMachineType, BOOL search)
{
    BOOL success = MyMapAndLoad (name, path, loadedImage, FALSE, TRUE, search);
    if (search && !success && GetLastError () == ERROR_FILE_NOT_FOUND)
        success = MyMapAndLoad (name, path, loadedImage, TRUE, TRUE, TRUE);
    if (success && requiredMachineType != 0 && (int)loadedImage->FileHeader->FileHeader.Machine != requiredMachineType)
    {
        RosUnMapAndLoad (loadedImage);
        return FALSE;
    }
    return success;
}

/* FNV-1a hash */
static DWORD HashDepKey (const char *name, WORD machineType)
{
  const unsigned char *cursor = (const unsigned char *) name;
  const DWORD prime = 16777619u;
  DWORD hash = 2166136261u;

  hash = (hash ^ (machineType & 0xff)) * prime;
  hash = (hash ^ (machineType >> 8)) * prime;
  for (; *cursor; cursor++)
    hash = (hash ^ *cursor) * prime;
  return hash;
}

int BuildDepTree (BuildTreeConfig* cfg, char *name, struct DepTreeElement *root, struct DepTreeElement *self)
{
  LOADED_IMAGE loaded_image;
  LOADED_IMAGE *img;
  IMAGE_DOS_HEADER *dos;
  HMODULE hmod;
  BOOL success;

  DWORD i, j;
  int soffs_len;
  soff_entry *soffs;

  if (cfg->multiple)
  {
    uint64_t s;
    struct DepTreeElement *canonical;
    /* The stack is never popped, so it is the set of all modules already
     * seen in this tree. A repeated module is kept as a leaf under this
     * parent: its subtree is not expanded again, but its export data is
     * copied from the original node so imports still resolve and each
     * node owns its memory (the GUI frees trees node by node). */
    for (s = 0; s < *cfg->stack_len; s++)
    {
      if ((*cfg->stack)[s] && stricmp ((*cfg->stack)[s], name) == 0)
      {
        canonical = FindProcessedDep (root, name, self->machineType, self);
        if (canonical != NULL)
        {
          self->machineType = canonical->machineType;
          self->isPE32plus = canonical->isPE32plus;
          self->mapped_address = canonical->mapped_address;
          if (canonical->resolved_module != NULL)
            self->resolved_module = strdup (canonical->resolved_module);
          if (canonical->export_module != NULL)
            self->export_module = strdup (canonical->export_module);
          if (canonical->exports != NULL && canonical->exports_len > 0)
          {
            uint64_t e;
            self->exports = (struct ExportTableItem *)
                malloc (sizeof (struct ExportTableItem) * (size_t) canonical->exports_len);
            if (self->exports != NULL)
            {
              memset (self->exports, 0,
                  sizeof (struct ExportTableItem) * (size_t) canonical->exports_len);
              self->exports_len = canonical->exports_len;
              for (e = 0; e < canonical->exports_len; e++)
              {
                self->exports[e] = canonical->exports[e];
                if (canonical->exports[e].name != NULL)
                  self->exports[e].name = strdup (canonical->exports[e].name);
                if (canonical->exports[e].forward_str != NULL)
                  self->exports[e].forward_str = strdup (canonical->exports[e].forward_str);
                self->exports[e].forward = NULL;
              }
            }
          }
          self->flags |= (canonical->flags & DEPTREE_UNRESOLVED);
        }
        self->flags |= DEPTREE_PROCESSED;
        return 0;
      }
    }
  }

  if (self->flags & DEPTREE_PROCESSED)
  {
    return 0;
  }

  memset(&loaded_image, 0, sizeof(LOADED_IMAGE));

  if (cfg->on_self)
  {
    char modpath[MAX_PATH];
    //success = GetModuleHandleExA (GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, name, &hmod);
    hmod = GetModuleHandle(name);
    success = !!hmod;
    if (!success)
      return 1;
    if (GetModuleFileNameA (hmod, modpath, MAX_PATH) == 0)
      return 1;
    if (self->resolved_module == NULL)
      self->resolved_module = strdup (modpath);

    dos = (IMAGE_DOS_HEADER *) hmod;
    loaded_image.FileHeader = (IMAGE_NT_HEADERS *) ((char *) hmod + dos->e_lfanew);
    loaded_image.Sections = (IMAGE_SECTION_HEADER *) ((char *) hmod + dos->e_lfanew + sizeof (IMAGE_NT_HEADERS));
    loaded_image.NumberOfSections = loaded_image.FileHeader->FileHeader.NumberOfSections;
    loaded_image.MappedAddress = (void *) hmod;
    if (self->machineType != 0 && (int)loaded_image.FileHeader->FileHeader.Machine != self->machineType)
        return 1;
  }
  else
  {
    const struct DepTreeElement **slot = NULL;
    const char *cached_path = NULL;
    if (cfg->dep_cache != NULL && self->machineType != 0)
    {
      DWORD hash = HashDepKey (name, self->machineType);
      const struct DepTreeElement *cached;
      slot = &cfg->dep_cache[hash % NTLDD_DEP_CACHE_SIZE];
      cached = *slot;
      if (cached != NULL && cached->machineType == self->machineType && strcmp (cached->module, name) == 0)
      {
        if (cached->flags & DEPTREE_UNRESOLVED)
        {
          self->flags |= DEPTREE_UNRESOLVED;
          return 1;
        }
        if (cfg->deps_only)
        {
          self->resolved_module = strdup (cached->resolved_module);
          self->isPE32plus = cached->isPE32plus;
          self->mapped_address = cached->mapped_address;
          PushStack (cfg->stack, cfg->stack_len, cfg->stack_size, name);
          self->flags |= DEPTREE_PROCESSED;
          BuildNamedDeps (cfg, root, self, cached);
          return 0;
        }
        if (cached->resolved_module != NULL && *cached->resolved_module != '\0' &&
            TryMapAndLoad (cached->resolved_module, NULL, &loaded_image, self->machineType, FALSE))
          cached_path = cached->resolved_module;
      }
    }
    success = cached_path != NULL;
    for (i = 0; i < cfg->searchPaths->count && !success; ++i)
    {
      success = TryMapAndLoad (name, cfg->searchPaths->path[i], &loaded_image, self->machineType, TRUE);
    }
    if (!success)
        success = TryMapAndLoad (name, NULL, &loaded_image, self->machineType, TRUE);
    if (!success)
    {
      self->flags |= DEPTREE_UNRESOLVED;
    }
    else if (self->resolved_module == NULL)
      self->resolved_module = strdup (cached_path ? cached_path : (loaded_image.ModuleName ? loaded_image.ModuleName : name));
    if (slot != NULL && cached_path == NULL && self->module != NULL && strcmp (self->module, name) == 0 &&
        (!success || (!(self->flags & DEPTREE_UNRESOLVED) && self->resolved_module != NULL &&
                      (cfg->deps_only || *self->resolved_module != '\0'))))
      *slot = self;
    if (!success)
      return 1;
  }
  {
    IMAGE_OPTIONAL_HEADER32 *OptionalHeader = (IMAGE_OPTIONAL_HEADER32 *)((char *)loaded_image.FileHeader + sizeof(IMAGE_FILE_HEADER) + sizeof(DWORD));
    self->machineType = (int)loaded_image.FileHeader->FileHeader.Machine;
    self->isPE32plus = OptionalHeader->Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
  }
  img = &loaded_image;

  PushStack (cfg->stack, cfg->stack_len, cfg->stack_size, name);

  self->mapped_address = loaded_image.MappedAddress;

  self->flags |= DEPTREE_PROCESSED;

  soffs_len = img->NumberOfSections;
  soffs = (soff_entry *) malloc (sizeof(soff_entry) * (soffs_len + 1));
  for (i = 0; i < img->NumberOfSections; i++)
  {
    soffs[i].start = img->Sections[i].VirtualAddress;
    soffs[i].end = soffs[i].start + (img->Sections[i].Misc.VirtualSize ? img->Sections[i].Misc.VirtualSize : img->Sections[i].SizeOfRawData);
    if (cfg->on_self)
      soffs[i].off = img->MappedAddress/* + img->Sections[i].VirtualAddress*/;
    else if (img->Sections[i].PointerToRawData != 0)
      soffs[i].off = img->MappedAddress + img->Sections[i].PointerToRawData - 
          img->Sections[i].VirtualAddress;
    else
      soffs[i].off = NULL;
  }
  soffs[img->NumberOfSections].start = 0;
  soffs[img->NumberOfSections].end = 0;
  soffs[img->NumberOfSections].off = 0;

  BuildDepTree32or64 (img, cfg, root, self, soffs, soffs_len);
  free (soffs);

  if (!cfg->on_self)
    RosUnMapAndLoad (&loaded_image);

  if (cfg->deps_only)
  {
    BuildNamedDeps (cfg, root, self, self);
    return 0;
  }

  /* Not sure if a forwarded export warrants an import. If it doesn't, then the dll to which the export is forwarded will NOT
   * be among the dependencies of this dll and it will be necessary to do yet another ProcessDep...
  for (i = 0; i < self->exports_len; i++)
  {
    if (self->exports[i]->forward_str != NULL && self-.exports[i]->forward == NULL)
    {
      char *forward_str_copy = NULL, *export_name = NULL, *rdot = NULL;
      DWORD export_ordinal = 0;
      forward_str_copy = strdup (self->exports[i]->forward_str);
      rdot = strrchr (forward_str_copy, '.');
      if (rdot != NULL && rdot[1] != 0)
      {
        rdot[0] = 0;
        export_name = &rdot[1];
        if (export_name[0] == '#' && export_name[1] >= '0' && export_name[1] <= '9')
        {
          export_ordinal = strtol (&export_name[1], NULL, 10);
          export_name = NULL;
        }
        self->exports[i]->forward = FindExportForward (forward_str_copy, export_name, export_ordinal);
      }
      free (forward_str_copy);
    }
  }
  */
  for (i = 0; i < self->imports_len; i++)
  {
    if (self->imports[i].mapped == NULL && self->imports[i].dll != NULL && (self->imports[i].name != NULL || self->imports[i].ordinal > 0))
    {
      struct DepTreeElement *dll = self->imports[i].dll;
      for (j = 0; j < dll->exports_len; j++)
      {
        if ((self->imports[i].name != NULL && dll->exports[j].name != NULL && strcmp (self->imports[i].name, dll->exports[j].name) == 0) ||
            (self->imports[i].ordinal > 0 && dll->exports[j].ordinal > 0 && self->imports[i].ordinal == dll->exports[j].ordinal))
        {
          self->imports[i].mapped = &dll->exports[j];
          break;
        }
      }
/*
      if (self->imports[i].mapped == NULL)
        printf ("Could not match %s (%d) in %s to %s\n", self->imports[i].name, self->imports[i].ordinal, self->module, dll->module);
*/
    }
  }
  /* By keeping items in the stack we turn it into a list of all
   * processed modules, this should be more effective at preventing
   * us from processing modules multiple times
   */
  /*PopStack (stack, stack_len, stack_size, name);*/
  return 0;
}
