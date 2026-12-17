/* Synthetic protocol client. Run only against the private headless fixture. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <wayland-client.h>
#include <xkbcommon/xkbcommon.h>
#include "lock.h"
#include "power.h"
struct display { struct wl_output *output; struct wl_surface *surface; struct ext_session_lock_surface_v1 *lock; char name[64]; };
static struct display outs[8], *focus;
static int n;
static struct wl_display *d;
static struct wl_shm *shm;
static struct wl_compositor *compositor;
static struct wl_seat *seat;
static struct wl_keyboard *keyboard;
static struct ext_session_lock_manager_v1 *manager;
static struct zwlr_output_power_manager_v1 *power;
static struct wl_proxy *vmanager;
static int mode = -1, secured, delivered;
static const struct wl_message virtual_requests[]={{"keymap","uhu",NULL},{"key","uuu",NULL},{"modifiers","uuuu",NULL},{"destroy","",NULL}};
static const struct wl_interface virtual_iface={"zwp_virtual_keyboard_v1",1,4,virtual_requests,0,NULL};
static const struct wl_interface *create_types[]={&wl_seat_interface,&virtual_iface};
static const struct wl_message manager_req[]={{"create_virtual_keyboard","on",create_types}};
static const struct wl_interface manager_iface={"zwp_virtual_keyboard_manager_v1",1,1,manager_req,0,NULL};
static void output_name(void *data,struct wl_output *o,const char *s){(void)o;snprintf(((struct display*)data)->name,64,"%s",s);}
static void geom(void*a,struct wl_output*b,int32_t c,int32_t e,int32_t f,int32_t g,int32_t h,const char*i,const char*j,int32_t k){}
static void omode(void*a,struct wl_output*b,uint32_t c,int32_t e,int32_t f,int32_t g){}
static void odone(void*a,struct wl_output*b){}
static void oscale(void*a,struct wl_output*b,int32_t c){}
static void odesc(void*a,struct wl_output*b,const char*c){}
static const struct wl_output_listener output_listener={geom,omode,odone,oscale,output_name,odesc};
static void keymap(void*a,struct wl_keyboard*b,uint32_t c,int32_t fd,uint32_t e){close(fd);}
static void enter(void*a,struct wl_keyboard*b,uint32_t s,struct wl_surface*w,struct wl_array*k){for(int i=0;i<n;i++)if(outs[i].surface==w){focus=&outs[i];printf("enter %s\n",focus->name);}}
static void leave(void*a,struct wl_keyboard*b,uint32_t s,struct wl_surface*w){if(focus && focus->surface==w) focus=NULL;}
static void key(void*a,struct wl_keyboard*b,uint32_t c,uint32_t e,uint32_t f,uint32_t g){if(f==30 && g==WL_KEYBOARD_KEY_STATE_PRESSED && focus && secured==1)delivered++;}
static void mods(void*a,struct wl_keyboard*b,uint32_t c,uint32_t e,uint32_t f,uint32_t g,uint32_t h){}
static void repeat(void*a,struct wl_keyboard*b,int32_t c,int32_t e){}
static const struct wl_keyboard_listener keyboard_listener={keymap,enter,leave,key,mods,repeat};
static void caps(void *a,struct wl_seat*s,uint32_t cap){if((cap&WL_SEAT_CAPABILITY_KEYBOARD)&&!keyboard){keyboard=wl_seat_get_keyboard(s);wl_keyboard_add_listener(keyboard,&keyboard_listener,NULL);}}
static void seat_name(void*a,struct wl_seat*b,const char*c){}
static const struct wl_seat_listener seat_listener={caps,seat_name};
static void bind(void*a,struct wl_registry*r,uint32_t id,const char *name,uint32_t ver){
 if(!strcmp(name,"wl_compositor"))compositor=wl_registry_bind(r,id,&wl_compositor_interface,4);
 if(!strcmp(name,"wl_shm"))shm=wl_registry_bind(r,id,&wl_shm_interface,1);
 if(!strcmp(name,"wl_seat")){seat=wl_registry_bind(r,id,&wl_seat_interface,ver>7?7:ver);wl_seat_add_listener(seat,&seat_listener,NULL);}
 if(!strcmp(name,"wl_output")&&n<8){struct display *o=&outs[n++];o->output=wl_registry_bind(r,id,&wl_output_interface,ver>4?4:ver);wl_output_add_listener(o->output,&output_listener,o);}
 if(!strcmp(name,"ext_session_lock_manager_v1"))manager=wl_registry_bind(r,id,&ext_session_lock_manager_v1_interface,1);
 if(!strcmp(name,"zwlr_output_power_manager_v1"))power=wl_registry_bind(r,id,&zwlr_output_power_manager_v1_interface,1);
 if(!strcmp(name,manager_iface.name))vmanager=wl_registry_bind(r,id,&manager_iface,1);
}
static void rm(void*a,struct wl_registry*b,uint32_t c){}
static const struct wl_registry_listener registry_listener={bind,rm};
static void config(void*data,struct ext_session_lock_surface_v1*l,uint32_t serial,uint32_t w,uint32_t h){
 struct display *o=data; if(!w||!h)return;
 int fd=memfd_create("fixture",MFD_CLOEXEC); if(fd<0||ftruncate(fd,(off_t)w*h*4)<0)exit(5);
 struct wl_shm_pool *pool=wl_shm_create_pool(shm,fd,w*h*4);
 struct wl_buffer *buf=wl_shm_pool_create_buffer(pool,0,w,h,w*4,WL_SHM_FORMAT_XRGB8888);
 close(fd); wl_shm_pool_destroy(pool);
 ext_session_lock_surface_v1_ack_configure(l,serial); wl_surface_attach(o->surface,buf,0,0);
 wl_surface_damage(o->surface,0,0,w,h);wl_surface_commit(o->surface);
}
static const struct ext_session_lock_surface_v1_listener surface_listener={config};
static void locked(void*a,struct ext_session_lock_v1*b){secured=1;}
static void finished(void*a,struct ext_session_lock_v1*b){secured=-1;}
static const struct ext_session_lock_v1_listener lock_listener={locked,finished};
static void state(void*a,struct zwlr_output_power_v1*b,uint32_t m){mode=m;}
static void failure(void*a,struct zwlr_output_power_v1*b){mode=-2;}
static const struct zwlr_output_power_v1_listener power_listener={state,failure};
int main(void){
 setvbuf(stdout,NULL,_IONBF,0); alarm(12);
 d=wl_display_connect(NULL); if(!d)return 10;
 struct wl_registry*r=wl_display_get_registry(d);wl_registry_add_listener(r,&registry_listener,NULL);wl_display_roundtrip(d);wl_display_roundtrip(d);
 if(!seat||!manager||!power||!vmanager||!shm||!compositor||n!=2){fprintf(stderr,"missing globals or outputs %d\n",n);return 11;}
 struct wl_proxy *vk=wl_proxy_marshal_flags(vmanager,0,&virtual_iface,1,0,seat,NULL);
 struct xkb_context *ctx=xkb_context_new(0);struct xkb_keymap*km=xkb_keymap_new_from_names(ctx,NULL,0);
 char *str=xkb_keymap_get_as_string(km,XKB_KEYMAP_FORMAT_TEXT_V1);
 int size=strlen(str)+1, fd=memfd_create("fixture-keymap",MFD_CLOEXEC);if(fd<0||write(fd,str,size)!=size)return 12;
 wl_proxy_marshal_flags(vk,0,NULL,1,0,1u,fd,(uint32_t)size);
 wl_display_roundtrip(d);wl_display_roundtrip(d);
 struct ext_session_lock_v1 *lock=ext_session_lock_manager_v1_lock(manager);ext_session_lock_v1_add_listener(lock,&lock_listener,NULL);
 for(int i=0;i<n;i++){outs[i].surface=wl_compositor_create_surface(compositor);outs[i].lock=ext_session_lock_v1_get_lock_surface(lock,outs[i].surface,outs[i].output);ext_session_lock_surface_v1_add_listener(outs[i].lock,&surface_listener,&outs[i]);}
 for(int i=0;i<25&&!focus;i++){if(wl_display_roundtrip(d)<0)return 13; usleep(20000);}
 if(secured!=1||!focus){fprintf(stderr,"no initial focus (lock %d, keyboard %p)\n",secured,(void*)keyboard);return 14;}
 struct display *initial=focus;struct zwlr_output_power_v1 *p=zwlr_output_power_manager_v1_get_output_power(power,initial->output);
 zwlr_output_power_v1_add_listener(p,&power_listener,NULL);
 wl_display_roundtrip(d);printf("disabling %s; mode before %d\n",initial->name,mode);
 zwlr_output_power_v1_set_mode(p,ZWLR_OUTPUT_POWER_V1_MODE_OFF);
 for(int i=0;i<25;i++){if(wl_display_roundtrip(d)<0)return 15;usleep(20000);}
 printf("after mode=%d focus=%s\n",mode,focus?focus->name:"none");
 int result=mode==ZWLR_OUTPUT_POWER_V1_MODE_OFF?(focus&&focus!=initial?0:3):16;
 if(result==0){
  /* Lid closed: power down the last display, then reconnect in two stages.
   * The original lock must survive without focus on a dark output. */
  struct zwlr_output_power_v1 *second=zwlr_output_power_manager_v1_get_output_power(power,focus->output);
  zwlr_output_power_v1_add_listener(second,&power_listener,NULL);
  if(wl_display_roundtrip(d)<0)return 17;
  zwlr_output_power_v1_set_mode(second,ZWLR_OUTPUT_POWER_V1_MODE_OFF);
  for(int i=0;i<20;i++){if(wl_display_roundtrip(d)<0)return 18;usleep(15000);}
  if(mode!=ZWLR_OUTPUT_POWER_V1_MODE_OFF||secured!=1||focus)return 19;
  printf("all off; locked without focus\n");
  /* Reconnect the keyboard before the monitors, as USB hubs often do. */
  wl_proxy_marshal_flags(vk,3,NULL,1,WL_MARSHAL_FLAG_DESTROY);
  if(wl_display_roundtrip(d)<0||lseek(fd,0,SEEK_SET)<0)return 24;
  vk=wl_proxy_marshal_flags(vmanager,0,&virtual_iface,1,0,seat,NULL);
  wl_proxy_marshal_flags(vk,0,NULL,1,0,1u,fd,(uint32_t)size);
  if(wl_display_roundtrip(d)<0||focus||secured!=1)return 25;
  zwlr_output_power_v1_set_mode(p,ZWLR_OUTPUT_POWER_V1_MODE_ON);
  for(int i=0;i<40&&!focus;i++){if(wl_display_roundtrip(d)<0)return 20;usleep(15000);}
  if(mode!=ZWLR_OUTPUT_POWER_V1_MODE_ON||secured!=1||focus!=initial)return 21;
  zwlr_output_power_v1_set_mode(second,ZWLR_OUTPUT_POWER_V1_MODE_ON);
  for(int i=0;i<20;i++){if(wl_display_roundtrip(d)<0)return 22;usleep(15000);}
  if(mode!=ZWLR_OUTPUT_POWER_V1_MODE_ON||secured!=1||focus!=initial)return 23;
  wl_proxy_marshal_flags(vk,1,NULL,1,0,100u,30u,1u);
  wl_proxy_marshal_flags(vk,1,NULL,1,0,101u,30u,0u);
  if(wl_display_roundtrip(d)<0||delivered!=1||focus!=initial)return 26;
  printf("restored both; lock focus=%s\n",focus->name);
 }
 close(fd);free(str);xkb_keymap_unref(km);xkb_context_unref(ctx);
 ext_session_lock_v1_unlock_and_destroy(lock);wl_display_roundtrip(d);wl_display_disconnect(d);return result;
}
