/* Acceptance-only file-read guard for the known Python/libc code paths.
 * This is not a security sandbox: direct syscalls can bypass an LD_PRELOAD hook.
 * Pair with syscall tracing; positive/negative controls are mandatory. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>

static int allowed(const char *path) {
  char absolute[PATH_MAX],copy[16384];
  const char *policy=getenv("DEFINITION_ALLOWED_READS");
  if(!policy || !path) return 0;
  if(!realpath(path,absolute)) {
    char parent[PATH_MAX],resolved[PATH_MAX];
    if(strlen(path)>=sizeof(parent))return 0;
    strcpy(parent,path);char *base=strrchr(parent,'/');
    if(!base || !base[1])return 0;*base++=0;
    if(!realpath(parent,resolved) || snprintf(absolute,sizeof(absolute),"%s/%s",resolved,base)>=(int)sizeof(absolute))return 0;
  }
  if(strlen(policy)>=sizeof(copy)) return 0;
  strcpy(copy,policy);
  char *save=NULL;
  for(char *p=strtok_r(copy,":",&save);p;p=strtok_r(NULL,":",&save)) {
    size_t n=strlen(p);
    if(!strncmp(absolute,p,n) && (!absolute[n] || absolute[n]=='/')) return 1;
  }
  return 0;
}
static int denied(const char *path,int flags) {
  if((flags&O_ACCMODE)==O_WRONLY) return 0;
  if(allowed(path))return 0;
  errno=EACCES;return 1;
}
#define OPEN_FN(name) \
int name(const char *path,int flags,...) { \
 static int (*original)(const char *,int,...);if(!original)original=dlsym(RTLD_NEXT,#name); \
 mode_t mode=0;if(flags&O_CREAT){va_list ap;va_start(ap,flags);mode=va_arg(ap,int);va_end(ap);} \
 if(denied(path,flags))return -1;return original(path,flags,mode);}
OPEN_FN(open)
OPEN_FN(open64)
#define FOPEN_FN(name) \
FILE *name(const char *path,const char *mode) { \
 static FILE *(*original)(const char *,const char *);if(!original)original=dlsym(RTLD_NEXT,#name); \
 if(mode && mode[0]=='r' && !allowed(path)){errno=EACCES;return NULL;}return original(path,mode);}
FOPEN_FN(fopen)
FOPEN_FN(fopen64)
