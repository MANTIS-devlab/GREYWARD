/* GREYWARD protected Administration terminal. SPDX-License-Identifier: GPL-3.0-only
 * No clipboard, drag/drop, user configuration, bus, virtual input or output IPC.
 * ext-session-lock excludes ordinary surfaces/input until explicit return.
 * Root admission is separate; this process runs as the requesting account.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <time.h>
#include <cairo/cairo.h>
#include <pango/pangocairo.h>
#include <librsvg/rsvg.h>
#include <selinux/selinux.h>
#include <vterm.h>
#include <wayland-client.h>
#include <xkbcommon/xkbcommon.h>
#include "ext-session-lock-v1-client-protocol.h"
#include "greyward-admin-logo.h"

#define MAX_OUTPUTS 8
#define MAX_ARGS 128
#define MAX_REQUEST 16384
#define CONTEXT "greyward_admin_u:greyward_admin_r:greyward_admin_t:s0"
#define SELF "/usr/lib/greyward/application-security/administration/terminal"
#define CELL_WIDTH 11
#define CELL_HEIGHT 26
#define CELL_FONT 17
#define HISTORY_LINES 1000
#define HISTORY_CELLS (256 * 1024)
#define TERMINAL_TOP 128
#define TERMINAL_MARGIN 28
/* Match libvterm's default cells to the surrounding graphite surface. Explicit
 * ANSI backgrounds and reverse video retain their application-defined colors. */
#define SURFACE_RED 10
#define SURFACE_GREEN 12
#define SURFACE_BLUE 15
struct output {
    uint32_t name;
    struct wl_output *output;
    struct wl_surface *surface;
    struct ext_session_lock_surface_v1 *lock_surface;
    struct wl_callback *frame_callback;
    bool needs_paint;
    int width, height;
    double approve_x, approve_y;
    int review_page_drawn;
    bool can_review;
    double cancel_x, cancel_y;
};
struct frame { struct wl_buffer *buffer; void *pixels; size_t size; };
struct history_line { VTermScreenCell *cells; int columns; };
static struct wl_display *display;
static struct wl_compositor *compositor;
static struct wl_shm *shm;
static struct wl_seat *seat;
static struct wl_keyboard *keyboard;
static struct wl_pointer *pointer;
static struct output *pointer_output, *keyboard_output;
static double pointer_x, pointer_y;
static bool end_hover, approve_hover, cancel_hover;
static int repeat_rate, repeat_delay;
static uint32_t repeat_code;
static bool repeating, synthesizing_repeat;
static int64_t repeat_due;
static struct ext_session_lock_manager_v1 *manager;
static struct ext_session_lock_v1 *lock;
static struct output outputs[MAX_OUTPUTS];
static struct xkb_context *xkb;
static struct xkb_keymap *keymap;
static struct xkb_state *keys;
static VTerm *terminal;
static VTermScreen *screen;
static int pty_fd = -1, request_fd = 3, rows = 24, columns = 80;
static pid_t child;
#define INPUT_QUEUE_SIZE 16384
static char input_queue[INPUT_QUEUE_SIZE];
static size_t input_length;
static bool locked, reviewed, finished, exiting, dirty = true;
static bool paused;
static bool end_pending, alternate_screen, cursor_visible = true;
static int font_size = CELL_FONT;
static struct history_line history[HISTORY_LINES];
static int history_head, history_count, history_cells, history_offset;
static double wheel_delta;
static int review_page, review_columns, review_rows, review_lines;
static GPtrArray *review_text;
#define REVIEW_TIMEOUT_MS 120000
#define REVIEW_ROW_HEIGHT 22
#define REVIEW_ROW_TOP 274
static unsigned live_frames;
static volatile sig_atomic_t interrupted;
static volatile sig_atomic_t pause_requested, resume_requested;
static volatile sig_atomic_t cache_requested;
static int64_t request_started;
static int64_t milliseconds(void);
static char request[MAX_REQUEST + MAX_ARGS + 2];
static char *arguments[MAX_ARGS + 3];
static int argument_count;
static const char *notice = "Press Enter to review and continue, or Escape to return to your desktop.";

static void stop(int sig) { (void)sig; interrupted = 1; }
static void pause_signal(int sig) { (void)sig; pause_requested = 1; }
static void resume_signal(int sig) { (void)sig; resume_requested = 1; }
static void cache_signal(int sig) { (void)sig; cache_requested = 1; }
static void fail(const char *message) { fprintf(stderr, "Administration unavailable: %s\n", message); exit(1); }
static void read_request(void) {
    struct stat st;
    if (fstat(request_fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != 0 || st.st_mode & 0022 ||
        st.st_size < 1 || st.st_size > MAX_REQUEST + MAX_ARGS) fail("invalid prepared request");
    if (lseek(request_fd, 0, SEEK_SET) < 0) fail("request seek");
    ssize_t n = read(request_fd, request, sizeof(request) - 1);
    if (n != st.st_size || request[n-1] != '\0') fail("incomplete prepared request");
    for (ssize_t offset = 0; offset < n;) {
        if (argument_count >= MAX_ARGS) fail("too many arguments");
        char *arg = request + offset;
        size_t length = strlen(arg);
        for (size_t i = 0; i < length; i++) if ((unsigned char)arg[i] < 32 || arg[i] == 127) fail("request control character");
        arguments[++argument_count] = arg;
        offset += (ssize_t)length + 1;
    }
    arguments[0] = "/usr/bin/sudo";
}
static int run_sudo(const char *fixed) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (!pid) {
        close(request_fd);
        if (fixed) execl("/usr/bin/sudo", "sudo", fixed, (char *)NULL);
        else execv("/usr/bin/sudo", arguments);
        _exit(126);
    }
    int status;
    while (waitpid(pid, &status, 0) < 0) if (errno != EINTR) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128;
}
static void console(void) {
    /* This PID remains the controlling-terminal session leader after bash exec;
     * timestamp_type=tty binds cache to its unchanged terminal/session identity. */
    read_request();
    close(4);
    unsetenv("WAYLAND_DISPLAY"); unsetenv("XDG_RUNTIME_DIR");
    if (run_sudo("-k") != 0 || run_sudo("-v") != 0) _exit(126);
    /* A lock/policy invalidation while PAM was still running cannot mint a
     * replacement ticket and execute the proposal after the invalidation. */
    if (cache_requested) { run_sudo("-K"); _exit(126); }
    int status = run_sudo(NULL);
    if (status != 0) { fprintf(stderr, "\nOperation failed (%d). No unrestricted fallback.\n", status); _exit(status); }
    close(request_fd);
    puts("\nAdministration. Authentication is cached here for two minutes.\n"
         "An existing root shell stays privileged until you exit it.\n"
         "Use exit to end this terminal, or Ctrl+Shift+Q to request closing it.\n");
    execl("/bin/bash", "bash", "--noprofile", "--norc", (char *)NULL);
    _exit(126);
}
static void release_buffer(void *data, struct wl_buffer *buffer) {
    struct frame *frame = data;
    wl_buffer_destroy(buffer); munmap(frame->pixels, frame->size); free(frame);
    if (live_frames) live_frames--;
}
static const struct wl_buffer_listener buffer_listener = { .release = release_buffer };
static void styled_text(cairo_t *cr, double x, double y, const char *value, int size, bool bold, bool mono) {
    PangoLayout *layout = pango_cairo_create_layout(cr);
    PangoFontDescription *font = pango_font_description_new();
    pango_font_description_set_family(font, mono ? "monospace" : "Inter");
    pango_font_description_set_absolute_size(font, size * PANGO_SCALE);
    pango_font_description_set_weight(font, bold ? PANGO_WEIGHT_SEMIBOLD : PANGO_WEIGHT_NORMAL);
    pango_layout_set_font_description(layout, font);
    pango_layout_set_text(layout, value, -1);
    cairo_move_to(cr, x, y); pango_cairo_show_layout(cr, layout);
    pango_font_description_free(font); g_object_unref(layout);
}
static void text(cairo_t *cr, double x, double y, const char *value, int size, bool bold) {
    styled_text(cr,x,y,value,size,bold,false);
}
static int paragraph(cairo_t *cr, double x, double y, double width, const char *value, int size) {
    PangoLayout *layout = pango_cairo_create_layout(cr);
    PangoFontDescription *font = pango_font_description_from_string("Inter");
    pango_font_description_set_absolute_size(font,size*PANGO_SCALE);
    pango_layout_set_font_description(layout,font);
    pango_layout_set_width(layout,(int)(width*PANGO_SCALE));
    pango_layout_set_wrap(layout,PANGO_WRAP_WORD_CHAR);
    pango_layout_set_spacing(layout,5*PANGO_SCALE);
    pango_layout_set_text(layout,value,-1);
    int height; pango_layout_get_pixel_size(layout,NULL,&height);
    cairo_move_to(cr,x,y); pango_cairo_show_layout(cr,layout);
    pango_font_description_free(font); g_object_unref(layout);
    return height;
}
static RsvgHandle *brand_logo;
static RsvgRectangle logo_ink;
static cairo_pattern_t *grain;
static void rounded(cairo_t *cr, double x, double y, double width, double height, double radius) {
    cairo_new_sub_path(cr);
    cairo_arc(cr,x+width-radius,y+radius,radius,-1.5707963268,0);
    cairo_arc(cr,x+width-radius,y+height-radius,radius,0,1.5707963268);
    cairo_arc(cr,x+radius,y+height-radius,radius,1.5707963268,3.1415926536);
    cairo_arc(cr,x+radius,y+radius,radius,3.1415926536,4.7123889804);
    cairo_close_path(cr);
}
static void texture(cairo_t *cr,double amount) {
    if(!grain){
        cairo_surface_t *tile=cairo_image_surface_create(CAIRO_FORMAT_RGB24,128,128);
        uint32_t *pixels=(uint32_t *)cairo_image_surface_get_data(tile);
        uint32_t seed=0x47524559;
        for(int i=0;i<128*128;i++){
            seed^=seed<<13;seed^=seed>>17;seed^=seed<<5;
            uint32_t shade=72+(seed%112);pixels[i]=(shade<<16)|(shade<<8)|shade;
        }
        cairo_surface_mark_dirty(tile);grain=cairo_pattern_create_for_surface(tile);
        cairo_pattern_set_extend(grain,CAIRO_EXTEND_REPEAT);cairo_surface_destroy(tile);
    }
    cairo_save(cr);cairo_set_source(cr,grain);cairo_paint_with_alpha(cr,amount);cairo_restore(cr);
}
static void material(cairo_t *cr,double x,double y,double width,double height,double radius,bool warning) {
    cairo_save(cr);
    rounded(cr,x,y+8,width,height,radius);cairo_set_source_rgba(cr,0,0,0,.24);cairo_fill(cr);
    rounded(cr,x,y,width,height,radius);cairo_clip(cr);
    cairo_pattern_t *p=cairo_pattern_create_linear(x,y,x+width*.45,y+height);
    if(warning){
        cairo_pattern_add_color_stop_rgb(p,0,.125,.079,.082);
        cairo_pattern_add_color_stop_rgb(p,1,.071,.056,.064);
    }else{
        cairo_pattern_add_color_stop_rgb(p,0,.12,.137,.153);
        cairo_pattern_add_color_stop_rgb(p,1,.058,.07,.085);
    }
    cairo_set_source(cr,p);cairo_paint(cr);cairo_pattern_destroy(p);texture(cr,.025);
    cairo_restore(cr);
    rounded(cr,x+.5,y+.5,width-1,height-1,radius);
    cairo_set_source_rgba(cr,warning?.85:.69,warning?.45:.77,warning?.44:.84,warning?.25:.20);
    cairo_set_line_width(cr,1);cairo_stroke(cr);
    cairo_save(cr);rounded(cr,x,y,width,height,radius);cairo_clip(cr);
    cairo_set_source_rgba(cr,.86,.91,.94,.13);cairo_rectangle(cr,x+radius,y,width-2*radius,1);cairo_fill(cr);
    cairo_restore(cr);
}
static void logo(cairo_t *cr,double x,double y,double size) {
    GError *error=NULL;
    if(!brand_logo){
        brand_logo=rsvg_handle_new_from_data(greyward_logo_svg,sizeof(greyward_logo_svg),&error);
        if(!brand_logo){if(error)g_error_free(error);fail("embedded branding unavailable");}
        RsvgRectangle canvas={0,0,1024,1024};
        if(!rsvg_handle_get_geometry_for_layer(brand_logo,NULL,&canvas,&logo_ink,NULL,&error)||logo_ink.width<=0||logo_ink.height<=0){
            if(error)g_error_free(error);
            fail("embedded branding geometry");
        }
    }
    double scale=size/(logo_ink.width>logo_ink.height?logo_ink.width:logo_ink.height);
    cairo_save(cr);
    cairo_translate(cr,x+(size-logo_ink.width*scale)/2,y+(size-logo_ink.height*scale)/2);
    cairo_scale(cr,scale,scale);cairo_translate(cr,-logo_ink.x,-logo_ink.y);
    RsvgRectangle viewport={0,0,1024,1024};
    if(!rsvg_handle_render_document(brand_logo,cr,&viewport,&error)){
        if(error)g_error_free(error);
        fail("embedded branding render");
    }
    cairo_restore(cr);
}
static void approval_button(cairo_t *cr,double x,double y,bool hover,bool final_page) {
    cairo_save(cr);rounded(cr,x,y,280,48,9);cairo_clip(cr);
    cairo_pattern_t *p=cairo_pattern_create_linear(0,y,0,y+48);
    cairo_pattern_add_color_stop_rgb(p,0,hover?.92:.84,hover?.95:.88,hover?.97:.91);
    cairo_pattern_add_color_stop_rgb(p,.48,hover?.79:.69,hover?.85:.77,hover?.89:.82);
    cairo_pattern_add_color_stop_rgb(p,1,hover?.72:.61,hover?.78:.69,hover?.83:.74);
    cairo_set_source(cr,p);cairo_paint(cr);cairo_pattern_destroy(p);texture(cr,.018);cairo_restore(cr);
    rounded(cr,x+.5,y+.5,279,47,9);cairo_set_source_rgba(cr,1,1,1,.44);cairo_set_line_width(cr,1);cairo_stroke(cr);
    cairo_set_source_rgb(cr,.055,.073,.092);text(cr,x+22,y+14,final_page?"Approve & authenticate":"Next page",15,true);
    cairo_set_source_rgba(cr,.08,.11,.14,.16);rounded(cr,x+230,y+11,38,26,5);cairo_fill(cr);
    cairo_set_source_rgb(cr,.12,.17,.20);text(cr,x+236,y+18,"Enter",10,true);
}
static void defaults(VTerm *vt) {
    VTermColor foreground, background;
    vterm_color_rgb(&foreground,220,226,229);
    vterm_color_rgb(&background,SURFACE_RED,SURFACE_GREEN,SURFACE_BLUE);
    vterm_state_set_default_colors(vterm_obtain_state(vt),&foreground,&background);
    /* Legible ANSI colors on graphite; indexed/true-color escape sequences
     * retain their semantics. Black remains actual black when explicitly set. */
    static const uint8_t palette[16][3]={
        {0,0,0},{207,132,131},{157,199,170},{213,196,156},
        {142,174,211},{181,159,203},{151,197,205},{220,226,229},
        {105,119,127},{229,160,155},{185,223,191},{235,217,174},
        {177,204,234},{209,187,228},{181,223,229},{246,248,249}
    };
    for(int i=0;i<16;i++){
        VTermColor color;vterm_color_rgb(&color,palette[i][0],palette[i][1],palette[i][2]);
        vterm_state_set_palette_color(vterm_obtain_state(vt),i,&color);
    }
}
static int cell_width(void) { return (CELL_WIDTH * font_size + CELL_FONT / 2) / CELL_FONT; }
static int cell_height(void) { return (CELL_HEIGHT * font_size + CELL_FONT / 2) / CELL_FONT; }

static void free_history_line(struct history_line *line) {
    explicit_bzero(line->cells, (size_t)line->columns * sizeof(*line->cells));
    free(line->cells);
    history_cells -= line->columns;
    *line = (struct history_line){0};
}

static void drop_oldest_line(void) {
    free_history_line(&history[history_head]);
    history_head = (history_head + 1) % HISTORY_LINES;
    history_count--;
}

static int clear_history(void *data) {
    (void)data;
    while (history_count) drop_oldest_line();
    history_offset = 0;
    wheel_delta = 0;
    dirty = true;
    return 1;
}

static int push_history(int cols, const VTermScreenCell *cells, void *data) {
    (void)data;
    if (paused || cols < 1 || cols > HISTORY_CELLS) return 1;
    VTermScreenCell *copy = malloc((size_t)cols * sizeof(*cells));
    if (!copy) return 1;
    memcpy(copy, cells, (size_t)cols * sizeof(*cells));
    while (history_count == HISTORY_LINES || history_cells + cols > HISTORY_CELLS)
        drop_oldest_line();
    history[(history_head + history_count) % HISTORY_LINES] = (struct history_line){copy, cols};
    history_count++;
    history_cells += cols;
    if (history_offset && history_offset < history_count) history_offset++;
    return 1;
}

static int pop_history(int cols, VTermScreenCell *cells, void *data) {
    (void)data;
    if (paused || cols < 1 || !history_count) return 0;
    struct history_line *line = &history[(history_head + history_count - 1) % HISTORY_LINES];
    VTermScreenCell blank = {.width = 1};
    vterm_state_get_default_colors(vterm_obtain_state(terminal), &blank.fg, &blank.bg);
    int copied = cols < line->columns ? cols : line->columns;
    memcpy(cells, line->cells, (size_t)copied * sizeof(*cells));
    /* If the new right edge splits a wide glyph, pad the incomplete glyph. */
    if (copied && cells[copied - 1].width > 1) cells[copied - 1] = blank;
    for (int col = copied; col < cols; col++) cells[col] = blank;
    free_history_line(line);
    if (history_offset > --history_count) history_offset = history_count;
    return 1;
}

static int terminal_property(VTermProp prop, VTermValue *value, void *data) {
    (void)data;
    if (prop == VTERM_PROP_ALTSCREEN) {
        alternate_screen = value->boolean;
        history_offset = 0;
        wheel_delta = 0;
    } else if (prop == VTERM_PROP_CURSORVISIBLE) {
        cursor_visible = value->boolean;
    }
    return 1;
}

static const VTermScreenCallbacks terminal_callbacks = {
    .settermprop = terminal_property,
    .sb_pushline = push_history,
    .sb_popline = pop_history,
    .sb_clear = clear_history,
};

static void scroll_history(int lines) {
    if (alternate_screen) return;
    int offset = history_offset + lines;
    if (offset < 0) offset = 0;
    if (offset > history_count) offset = history_count;
    if (offset != history_offset) {
        history_offset = offset;
        dirty = true;
    }
}

static void resize_terminal(void) {
    const struct output *out = keyboard_output;
    if (!out || !out->width || !out->height) return;
    int width = out->width, height = out->height;
    int next_columns = (width - 2 * TERMINAL_MARGIN) / cell_width();
    int next_rows = (height - TERMINAL_TOP - 70) / cell_height();
    if (next_columns < 20) next_columns = 20;
    if (next_rows < 5) next_rows = 5;
    if (next_columns == columns && next_rows == rows) return;
    columns = next_columns;
    rows = next_rows;
    if (terminal) vterm_set_size(terminal, rows, columns);
    if (pty_fd >= 0) {
        struct winsize size = {.ws_row = rows, .ws_col = columns};
        if (ioctl(pty_fd, TIOCSWINSZ, &size) < 0 && errno != EIO) interrupted = 1;
    }
    dirty = true;
}

static int visible_cell(VTermScreen *cells, int row, int col, VTermScreenCell *cell) {
    row -= history_offset;
    if (row >= 0) return vterm_screen_get_cell(cells, (VTermPos){row,col}, cell);
    const struct history_line *line = &history[(history_head + history_count + row) % HISTORY_LINES];
    if (col >= line->columns) return 0;
    *cell = line->cells[col];
    return 1;
}

struct cell_painter {
    PangoLayout *layout;
    PangoFontDescription *fonts[4];
};

static void init_cell_painter(struct cell_painter *painter, cairo_t *cr) {
    painter->layout = pango_cairo_create_layout(cr);
    for (int i = 0; i < 4; i++) {
        PangoFontDescription *font = pango_font_description_new();
        pango_font_description_set_family(font, "monospace");
        pango_font_description_set_absolute_size(font, font_size * PANGO_SCALE);
        if (i & 1) pango_font_description_set_weight(font, PANGO_WEIGHT_SEMIBOLD);
        if (i & 2) pango_font_description_set_style(font, PANGO_STYLE_ITALIC);
        painter->fonts[i] = font;
    }
}

static void destroy_cell_painter(struct cell_painter *painter) {
    g_object_unref(painter->layout);
    for (int i = 0; i < 4; i++) pango_font_description_free(painter->fonts[i]);
}

static void draw_cell(cairo_t *cr, struct cell_painter *painter, VTermScreen *cells, int row, int col) {
    VTermScreenCell cell;
    if (!visible_cell(cells,row,col,&cell) || cell.width < 1 || cell.chars[0] == UINT32_MAX) return;
    VTermColor fg=cell.fg,bg=cell.bg;
    vterm_screen_convert_color_to_rgb(cells,&fg); vterm_screen_convert_color_to_rgb(cells,&bg);
    if (cell.attrs.reverse) { VTermColor swap=fg;fg=bg;bg=swap; }
    double x=TERMINAL_MARGIN+col*cell_width(), y=TERMINAL_TOP+row*cell_height();
    /* Blank cells can carry an ANSI background (erase/full-screen tools). */
    /* Default cells reveal the continuous material, avoiding rectangular
     * patches around text. Explicit backgrounds still paint, including black. */
    if(bg.rgb.red!=SURFACE_RED||bg.rgb.green!=SURFACE_GREEN||bg.rgb.blue!=SURFACE_BLUE){
        cairo_set_source_rgb(cr,bg.rgb.red/255.0,bg.rgb.green/255.0,bg.rgb.blue/255.0);
        cairo_rectangle(cr,x,y,cell_width()*cell.width,cell_height());cairo_fill(cr);
    }
    if (!cell.chars[0]) return;
    char glyph[32]={0}; int offset=0;
    for (int i=0;i<VTERM_MAX_CHARS_PER_CELL && cell.chars[i];i++) {
        if (offset>24) break;
        offset+=g_unichar_to_utf8(cell.chars[i],glyph+offset);
    }
    cairo_set_source_rgb(cr,fg.rgb.red/255.0,fg.rgb.green/255.0,fg.rgb.blue/255.0);
    int style = (cell.attrs.bold ? 1 : 0) | (cell.attrs.italic ? 2 : 0);
    pango_layout_set_font_description(painter->layout, painter->fonts[style]);
    pango_layout_set_text(painter->layout, glyph, offset);
    cairo_move_to(cr, x, y + 2);
    pango_cairo_show_layout(cr, painter->layout);
    if (cell.attrs.underline) {
        cairo_rectangle(cr, x, y + cell_height() - 3, cell_width() * cell.width, 1);
        cairo_fill(cr);
    }
    if (cell.attrs.strike) {
        cairo_rectangle(cr, x, y + cell_height() / 2, cell_width() * cell.width, 1);
        cairo_fill(cr);
    }
}
static void frame_done(void *data, struct wl_callback *callback, uint32_t time) {
    (void)time;
    struct output *out = data;
    wl_callback_destroy(callback);
    out->frame_callback = NULL;
}

static const struct wl_callback_listener frame_listener = {.done = frame_done};

static void cancel_frame(struct output *out) {
    if (!out->frame_callback) return;
    wl_callback_destroy(out->frame_callback);
    out->frame_callback = NULL;
}

static void paint(struct output *out) {
    if (!out->needs_paint || !out->width || !out->height || out->frame_callback ||
        live_frames >= MAX_OUTPUTS * 2) return;
    int width = out->width, height = out->height, stride = width * 4;
    if (width > 8192 || height > 8192 || width < 64 || height < 64) fail("unsupported output geometry");
    struct frame *frame = calloc(1, sizeof(*frame));
    if (!frame) fail("memory");
    frame->size = (size_t)stride * height;
    int fd = memfd_create("greyward-administration-pixels", MFD_CLOEXEC);
    if (fd < 0 || ftruncate(fd, frame->size)) fail("pixel buffer");
    frame->pixels = mmap(NULL, frame->size, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    if (frame->pixels == MAP_FAILED) fail("pixel mapping");
    /* Wayland's server imports SHM with a writable mapping. Only this dedicated
     * pixel type is shared with the trusted display; no terminal/PTTY memory,
     * request, configuration or authentication descriptor is exported. */
    struct wl_shm_pool *pool = wl_shm_create_pool(shm, fd, frame->size);
    frame->buffer = wl_shm_pool_create_buffer(pool, 0, width, height, stride, WL_SHM_FORMAT_XRGB8888);
    close(fd); wl_shm_pool_destroy(pool);
    wl_buffer_add_listener(frame->buffer, &buffer_listener, frame); live_frames++;
    cairo_surface_t *surface = cairo_image_surface_create_for_data(frame->pixels, CAIRO_FORMAT_RGB24, width, height, stride);
    cairo_t *cr = cairo_create(surface);
    out->can_review=false;
    cairo_set_source_rgb(cr,SURFACE_RED/255.0,SURFACE_GREEN/255.0,SURFACE_BLUE/255.0); cairo_paint(cr);
    texture(cr,.012);
    cairo_pattern_t *gradient = cairo_pattern_create_linear(0,0,0,110);
    cairo_pattern_add_color_stop_rgb(gradient,0,.09,.105,.12);
    cairo_pattern_add_color_stop_rgb(gradient,1,.039,.047,.059);
    cairo_set_source(cr,gradient); cairo_rectangle(cr,0,0,width,110); cairo_fill(cr); cairo_pattern_destroy(gradient);
    cairo_set_source_rgba(cr,.74,.81,.84,.20); cairo_rectangle(cr,0,109,width,1);cairo_fill(cr);
    logo(cr,30,25,58);
    cairo_set_source_rgb(cr,.70,.77,.81);text(cr,112,18,"GREYWARD",11,true);
    cairo_set_source_rgb(cr,.91,.58,.57);text(cr,110,36,"Administration",30,true);
    cairo_set_source_rgb(cr,.59,.66,.71);text(cr,112,77,"Privileged workspace",12,false);
    if(width>=1000){
        cairo_set_source_rgb(cr,.78,.83,.85);text(cr,width-372,28,"Protected input",14,true);
        cairo_set_source_rgb(cr,.61,.69,.72);text(cr,width-372,55,"Ctrl+Alt+F12 to verify  ·  Clipboard off",13,false);
    }
    if (!reviewed) {
        double card_width=width-48;
        if(card_width>1000)card_width=1000;
        double left=(width-card_width)/2;
        cairo_set_source_rgb(cr,.91,.94,.95);text(cr,left,130,"Review sudo request",25,true);
        cairo_set_source_rgb(cr,.69,.75,.80);
        paragraph(cr,left,169,card_width,
            "This command can read protected files, change security settings or delete data. Review every page before you authenticate.",14);
        if (review_text && width >= 480 && height >= 470) {
            int first=review_page*review_rows;
            int last=first+review_rows;
            if(last>review_lines)last=review_lines;
            bool final_page=last==review_lines;
            char caption[128];
            snprintf(caption,sizeof(caption),"/usr/bin/sudo  ·  %d arguments  ·  Page %d of %d",
                argument_count,review_page+1,(review_lines+review_rows-1)/review_rows);
            material(cr,left,223,card_width,56+review_rows*REVIEW_ROW_HEIGHT,12,false);
            cairo_set_source_rgb(cr,.71,.79,.84);text(cr,left+20,239,caption,14,true);
            cairo_set_source_rgb(cr,.91,.94,.96);
            for(int i=first;i<last;i++)
                styled_text(cr,left+20,REVIEW_ROW_TOP+(i-first)*REVIEW_ROW_HEIGHT,
                    g_ptr_array_index(review_text,i),14,false,true);
            double action_y=293+review_rows*REVIEW_ROW_HEIGHT;
            out->approve_x=left;out->approve_y=action_y;
            out->cancel_x=left+294;out->cancel_y=action_y;
            out->review_page_drawn=review_page;
            out->can_review=milliseconds()-request_started<REVIEW_TIMEOUT_MS;
            if(out->can_review) {
                approval_button(cr,left,action_y,approve_hover,final_page);
                material(cr,left+294,action_y,126,48,9,false);
                if(cancel_hover){
                    rounded(cr,left+294,action_y,126,48,9);
                    cairo_set_source_rgba(cr,.75,.83,.90,.09);cairo_fill(cr);
                }
                cairo_set_source_rgb(cr,.84,.89,.93);text(cr,left+311,action_y+14,"Cancel · Esc",14,true);
            }
            notice=out->can_review
                ? "Enter: continue  ·  Page Up: previous page  ·  Esc: cancel  ·  Escapes show exact argument bytes"
                : "Review expired. Press Escape and request Administration again.";
        } else {
            notice="This display is too small to review the request. Use another display or press Escape.";
        }
    } else if (screen) {
        cairo_save(cr);
        cairo_rectangle(cr, TERMINAL_MARGIN, TERMINAL_TOP,
                        width - 2 * TERMINAL_MARGIN, height - TERMINAL_TOP - 60);
        cairo_clip(cr);
        struct cell_painter painter;
        init_cell_painter(&painter, cr);
        for (int row = 0; row < rows; row++)
            for (int col = 0; col < columns; col++) draw_cell(cr, &painter, screen, row, col);
        destroy_cell_painter(&painter);
        if (!history_offset && cursor_visible && !finished) {
            VTermPos cursor;
            vterm_state_get_cursorpos(vterm_obtain_state(terminal), &cursor);
            cairo_set_source_rgba(cr,.80,.85,.86,.4);
            cairo_rectangle(cr, TERMINAL_MARGIN + cursor.col * cell_width(),
                            TERMINAL_TOP + cursor.row * cell_height(), cell_width(), cell_height());
            cairo_fill(cr);
        }
        cairo_restore(cr);
    }
    cairo_set_source_rgb(cr,.045,.055,.066);cairo_rectangle(cr,0,height-60,width,60);cairo_fill(cr);
    cairo_set_source_rgba(cr,.70,.78,.82,.16);cairo_rectangle(cr,0,height-60,width,1);cairo_fill(cr);
    char history_notice[144];
    const char *footer = notice;
    if (end_pending) {
        footer = "End Administration and interrupt its commands? Repeat the action to confirm or press Esc.";
    } else if (history_offset) {
        snprintf(history_notice, sizeof(history_notice),
                 "History · %d lines above live · Shift+PgUp/PgDn: browse · Shift+End: return",
                 history_offset);
        footer = history_notice;
    }
    cairo_set_source_rgb(cr,.67,.75,.79);paragraph(cr,28,height-45,width-220,footer,13);
    cairo_set_source_rgb(cr,end_hover?.24:.085,end_hover?.12:.103,end_hover?.13:.12);
    rounded(cr,width-164,height-44,144,32,7);cairo_fill_preserve(cr);
    cairo_set_source_rgba(cr,.75,.82,.85,.20);cairo_stroke(cr);
    cairo_set_source_rgb(cr,.85,.88,.89);text(cr,width-144,height-37,"End session",14,true);
    cairo_destroy(cr);cairo_surface_flush(surface);cairo_surface_destroy(surface);
    wl_surface_attach(out->surface,frame->buffer,0,0);
    wl_surface_damage(out->surface,0,0,width,height);
    out->frame_callback = wl_surface_frame(out->surface);
    wl_callback_add_listener(out->frame_callback, &frame_listener, out);
    wl_surface_commit(out->surface);
    out->needs_paint = false;
}

static void flush_terminal_input(void) {
    if(pty_fd<0||!input_length)return;
    ssize_t sent=write(pty_fd,input_queue,input_length);
    if(sent>0){
        input_length-=(size_t)sent;
        memmove(input_queue,input_queue+sent,input_length);
        explicit_bzero(input_queue+input_length,(size_t)sent);
    }else if(sent<0&&errno!=EAGAIN&&errno!=EINTR){
        interrupted=1;
    }
}

static void output_write(const char *bytes,size_t size,void *data) {
    (void)data;
    if(pty_fd<0)return;
    if(size>sizeof(input_queue)-input_length){
        /* Fail closed rather than run a partially entered command. */
        interrupted=1;
        return;
    }
    memcpy(input_queue+input_length,bytes,size);
    input_length+=size;
    flush_terminal_input();
}

static void read_pty(void) {
    unsigned char bytes[8192];
    bool received = false;
    /* Batch terminal updates without starving Wayland input or the heartbeat. */
    for (int chunk = 0; chunk < 8; chunk++) {
        ssize_t size = read(pty_fd, bytes, sizeof(bytes));
        if (size > 0) {
            vterm_input_write(terminal, (const char *)bytes, (size_t)size);
            received = true;
        } else if (size == 0 || (size < 0 && errno == EIO)) {
            finished = true;
            close(pty_fd);
            pty_fd = -1;
            explicit_bzero(input_queue, input_length);
            input_length = 0;
            notice = "Administration finished. Press Enter or Escape to return to your desktop.";
            dirty = true;
            break;
        } else {
            break;
        }
    }
    explicit_bzero(bytes, sizeof(bytes));
    if (received) {
        vterm_screen_flush_damage(screen);
        dirty = true;
    }
}
static void refresh_review_layout(void) {
    int min_columns=105, min_rows=32;
    bool display_available=false;
    for(int i=0;i<MAX_OUTPUTS;i++){
        struct output *out=&outputs[i];
        if(!out->surface||out->width<480||out->height<470)continue;
        display_available=true;
        int cols=(out->width-88)/9;
        int rows_for_output=(out->height-411)/REVIEW_ROW_HEIGHT;
        if(cols<min_columns)min_columns=cols;
        if(rows_for_output<min_rows)min_rows=rows_for_output;
    }
    if(!display_available)return;
    if(review_text&&min_columns==review_columns&&min_rows==review_rows)return;
    review_page=0;review_columns=min_columns;review_rows=min_rows;
    if(review_text)g_ptr_array_free(review_text,TRUE);
    review_text=g_ptr_array_new_with_free_func(g_free);
    for(int i=0;i<MAX_OUTPUTS;i++)outputs[i].can_review=false;
    for(int i=1;i<=argument_count;i++){
        /* Escape control and non-ASCII bytes and literal quotes/backslashes.
         * Monospace wrapping then cannot conceal bidi or zero-width content. */
        char *escaped=g_strescape(arguments[i],NULL);
        char *label=g_strdup_printf("%d: \"%s\"",i,escaped);
        size_t length=strlen(label);
        for(size_t start=0;start<length;start+=(size_t)review_columns)
            g_ptr_array_add(review_text,g_strndup(label+start,(size_t)review_columns));
        g_free(label);g_free(escaped);
    }
    review_lines=(int)review_text->len;
}

static void start_console(void) {
    if (write(4,"REVIEWED\n",9) != 9) { exiting = true; return; }
    struct winsize size = {.ws_row=rows,.ws_col=columns};
    child = forkpty(&pty_fd,NULL,NULL,&size);
    if (child < 0) fail("private terminal");
    if (!child) {
        int flags = fcntl(request_fd,F_GETFD);
        if (flags < 0 || fcntl(request_fd,F_SETFD,flags & ~FD_CLOEXEC)) _exit(126);
        execl(SELF,"terminal","--console",(char *)NULL);_exit(126);
    }
    close(request_fd);request_fd=-1;
    fcntl(pty_fd,F_SETFL,fcntl(pty_fd,F_GETFL)|O_NONBLOCK);
    terminal=vterm_new(rows,columns);if (!terminal)fail("terminal allocation");
    defaults(terminal);
    vterm_set_utf8(terminal,1);vterm_output_set_callback(terminal,output_write,NULL);
    screen=vterm_obtain_screen(terminal);vterm_screen_enable_altscreen(screen,1);
    vterm_screen_set_callbacks(screen, &terminal_callbacks, NULL);
    vterm_screen_reset(screen,1);reviewed=true;
    notice="Scroll or Shift+PgUp/PgDn: history  ·  Ctrl++/−/0: text size  ·  Clipboard off";
}
static void advance_review(struct output *out) {
    if(reviewed||!out||!out->can_review||out->review_page_drawn!=review_page||
            milliseconds()-request_started>=REVIEW_TIMEOUT_MS)return;
    if((review_page+1)*review_rows>=review_lines)start_console();
    else review_page++;
    dirty=true;
}

static void map_keys(void *data, struct wl_keyboard *kb, uint32_t format, int32_t fd, uint32_t size) {
    (void)data;(void)kb;
    if (format != WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1 || size > 1024*1024 || !size) {close(fd);return;}
    char *map=mmap(NULL,size,PROT_READ,MAP_PRIVATE,fd,0);
    if(map==MAP_FAILED){close(fd);return;}
    if(map[size-1]){munmap(map,size);close(fd);return;}
    if(keys)xkb_state_unref(keys);
    if(keymap)xkb_keymap_unref(keymap);
    keymap=xkb_keymap_new_from_string(xkb,map,XKB_KEYMAP_FORMAT_TEXT_V1,0);
    keys=keymap?xkb_state_new(keymap):NULL;munmap(map,size);close(fd);
}
static struct output *find_output(struct wl_surface *surface) {
    for (int i = 0; i < MAX_OUTPUTS; i++)
        if (outputs[i].surface == surface) return &outputs[i];
    return NULL;
}
static void enter(void *d,struct wl_keyboard *k,uint32_t serial,struct wl_surface *s,struct wl_array *a){
    (void)d;(void)k;(void)serial;(void)a;
    keyboard_output = find_output(s);
    resize_terminal();
}
static int64_t milliseconds(void){struct timespec now;clock_gettime(CLOCK_MONOTONIC,&now);return (int64_t)now.tv_sec*1000+now.tv_nsec/1000000;}
static void leave(void *d,struct wl_keyboard *k,uint32_t serial,struct wl_surface *s){
    (void)d;(void)k;(void)serial;(void)s;
    keyboard_output = NULL;
    repeating = false;
}
static void request_end(void) {
    if (!reviewed || finished || end_pending) exiting = true;
    else end_pending = true;
    dirty = true;
}
static VTermKey terminal_key(xkb_keysym_t sym) {
    if (sym >= XKB_KEY_F1 && sym <= XKB_KEY_F12)
        return VTERM_KEY_FUNCTION(sym - XKB_KEY_F1 + 1);
    switch (sym) {
    case XKB_KEY_Return: case XKB_KEY_KP_Enter: return VTERM_KEY_ENTER;
    case XKB_KEY_BackSpace: return VTERM_KEY_BACKSPACE;
    case XKB_KEY_Tab: case XKB_KEY_ISO_Left_Tab: return VTERM_KEY_TAB;
    case XKB_KEY_Escape: return VTERM_KEY_ESCAPE;
    case XKB_KEY_Up: case XKB_KEY_KP_Up: return VTERM_KEY_UP;
    case XKB_KEY_Down: case XKB_KEY_KP_Down: return VTERM_KEY_DOWN;
    case XKB_KEY_Left: case XKB_KEY_KP_Left: return VTERM_KEY_LEFT;
    case XKB_KEY_Right: case XKB_KEY_KP_Right: return VTERM_KEY_RIGHT;
    case XKB_KEY_Home: case XKB_KEY_KP_Home: return VTERM_KEY_HOME;
    case XKB_KEY_End: case XKB_KEY_KP_End: return VTERM_KEY_END;
    case XKB_KEY_Insert: case XKB_KEY_KP_Insert: return VTERM_KEY_INS;
    case XKB_KEY_Delete: case XKB_KEY_KP_Delete: return VTERM_KEY_DEL;
    case XKB_KEY_Page_Up: case XKB_KEY_KP_Page_Up: return VTERM_KEY_PAGEUP;
    case XKB_KEY_Page_Down: case XKB_KEY_KP_Page_Down: return VTERM_KEY_PAGEDOWN;
    default: return VTERM_KEY_NONE;
    }
}
static bool terminal_shortcut(xkb_keysym_t sym, bool ctrl, bool shift, bool alt) {
    if (ctrl && alt && sym == XKB_KEY_F12) return true; /* Compositor verification chord. */
    if (ctrl && shift && !alt && (sym == XKB_KEY_Q || sym == XKB_KEY_q)) {
        request_end();
        return true;
    }
    if (end_pending) {
        if (sym == XKB_KEY_Escape) end_pending = false;
        return true;
    }
    VTermKey vk = terminal_key(sym);
    if (!alternate_screen && !ctrl && shift && !alt) {
        if (vk == VTERM_KEY_PAGEUP || vk == VTERM_KEY_PAGEDOWN) {
            scroll_history(vk == VTERM_KEY_PAGEUP ? rows - 1 : 1 - rows);
            return true;
        }
        if (vk == VTERM_KEY_END) {
            scroll_history(-history_offset);
            return true;
        }
    }
    if (ctrl && !alt) {
        int next_size = font_size;
        if (sym == XKB_KEY_plus || sym == XKB_KEY_equal || sym == XKB_KEY_KP_Add) next_size += 2;
        else if (sym == XKB_KEY_minus || sym == XKB_KEY_KP_Subtract) next_size -= 2;
        else if (sym == XKB_KEY_0 || sym == XKB_KEY_KP_0) next_size = CELL_FONT;
        else next_size = 0;
        if (next_size) {
            if (next_size < 11) next_size = 11;
            if (next_size > 29) next_size = 29;
            font_size = next_size;
            resize_terminal();
            return true;
        }
    }
    /* Returning to the live view is a separate action from entering text. */
    if (history_offset && (vk != VTERM_KEY_NONE || xkb_keysym_to_utf32(sym))) {
        scroll_history(-history_offset);
        repeating = false;
        return true;
    }
    return false;
}
static void key(void *d,struct wl_keyboard *k,uint32_t serial,uint32_t time,uint32_t code,uint32_t state) {
    (void)d;(void)k;(void)serial;(void)time;
    if(state==WL_KEYBOARD_KEY_STATE_RELEASED&&repeat_code==code)repeating=false;
    if(state!=WL_KEYBOARD_KEY_STATE_PRESSED||!keys||!locked||!keyboard_output)return;
    xkb_keysym_t sym=xkb_state_key_get_one_sym(keys,code+8);
    bool ctrl=xkb_state_mod_name_is_active(keys,XKB_MOD_NAME_CTRL,XKB_STATE_MODS_EFFECTIVE);
    bool shift=xkb_state_mod_name_is_active(keys,XKB_MOD_NAME_SHIFT,XKB_STATE_MODS_EFFECTIVE);
    bool alt=xkb_state_mod_name_is_active(keys,XKB_MOD_NAME_ALT,XKB_STATE_MODS_EFFECTIVE);
    if(!reviewed){
        if(sym==XKB_KEY_Escape)exiting=true;
        if(sym==XKB_KEY_Return||sym==XKB_KEY_KP_Enter||sym==XKB_KEY_Page_Down) {
            if(sym!=XKB_KEY_Page_Down||(review_page+1)*review_rows<review_lines)
                advance_review(keyboard_output);
        }else if(sym==XKB_KEY_Page_Up&&review_page>0){
            review_page--;dirty=true;
        }
    }else if(terminal_shortcut(sym,ctrl,shift,alt)){
        /* Local controls are consumed before sending any bytes to the PTY. */
    }else if(finished){
        if(terminal_key(sym)==VTERM_KEY_ENTER||sym==XKB_KEY_Escape)exiting=true;
    }else{
        if(!synthesizing_repeat&&repeat_rate>0&&xkb_keymap_key_repeats(keymap,code+8)){
            repeat_code=code;repeat_due=milliseconds()+repeat_delay;repeating=true;
        }
        VTermModifier mod=(ctrl?VTERM_MOD_CTRL:0)|(alt?VTERM_MOD_ALT:0)|(shift?VTERM_MOD_SHIFT:0);
        VTermKey vk=terminal_key(sym);
        if(vk!=VTERM_KEY_NONE)vterm_keyboard_key(terminal,vk,mod);
        else {uint32_t point=xkb_keysym_to_utf32(sym);if(point)vterm_keyboard_unichar(terminal,point,mod);}
    }
    dirty=true;
}
static void modifiers(void *d,struct wl_keyboard *k,uint32_t serial,uint32_t depressed,uint32_t latched,uint32_t locked_mod,uint32_t group){(void)d;(void)k;(void)serial;if(keys)xkb_state_update_mask(keys,depressed,latched,locked_mod,0,0,group);}
static void repeat(void *d,struct wl_keyboard *k,int32_t rate,int32_t delay){(void)d;(void)k;repeat_rate=rate>60?60:rate;repeat_delay=delay<100?100:delay;if(rate<=0)repeating=false;}
static const struct wl_keyboard_listener keyboard_listener={map_keys,enter,leave,key,modifiers,repeat};
static void pointer_motion(void *d,struct wl_pointer *p,uint32_t time,wl_fixed_t x,wl_fixed_t y){
    (void)d;(void)p;(void)time;pointer_x=wl_fixed_to_double(x);pointer_y=wl_fixed_to_double(y);
    bool hover=pointer_output&&pointer_x>=pointer_output->width-164&&pointer_x<=pointer_output->width-20&&pointer_y>=pointer_output->height-44&&pointer_y<=pointer_output->height-12;
    if(hover!=end_hover){end_hover=hover;dirty=true;}
    hover=pointer_output&&pointer_output->can_review&&pointer_x>=pointer_output->approve_x&&pointer_x<=pointer_output->approve_x+280&&pointer_y>=pointer_output->approve_y&&pointer_y<=pointer_output->approve_y+48;
    if(hover!=approve_hover){approve_hover=hover;dirty=true;}
    hover=pointer_output&&pointer_output->can_review&&pointer_x>=pointer_output->cancel_x&&pointer_x<=pointer_output->cancel_x+126&&pointer_y>=pointer_output->cancel_y&&pointer_y<=pointer_output->cancel_y+48;
    if(hover!=cancel_hover){cancel_hover=hover;dirty=true;}
}
static void pointer_enter(void *d,struct wl_pointer *p,uint32_t serial,struct wl_surface *s,wl_fixed_t x,wl_fixed_t y){
    (void)serial;pointer_output=find_output(s);wheel_delta=0;pointer_motion(d,p,0,x,y);
}
static void pointer_leave(void *d,struct wl_pointer *p,uint32_t serial,struct wl_surface *s){(void)d;(void)p;(void)serial;(void)s;pointer_output=NULL;end_hover=false;approve_hover=false;cancel_hover=false;dirty=true;}
static void pointer_button(void *d,struct wl_pointer *p,uint32_t serial,uint32_t time,uint32_t button,uint32_t state){
    (void)d;(void)p;(void)serial;(void)time;
    if(button==0x110&&state==WL_POINTER_BUTTON_STATE_RELEASED&&locked&&!reviewed&&pointer_output&&pointer_output->can_review
            &&pointer_x>=pointer_output->cancel_x&&pointer_x<=pointer_output->cancel_x+126
            &&pointer_y>=pointer_output->cancel_y&&pointer_y<=pointer_output->cancel_y+48)exiting=true;
    if(button==0x110&&state==WL_POINTER_BUTTON_STATE_RELEASED&&locked&&!reviewed&&pointer_output&&pointer_output->can_review
            &&pointer_x>=pointer_output->approve_x&&pointer_x<=pointer_output->approve_x+280
            &&pointer_y>=pointer_output->approve_y&&pointer_y<=pointer_output->approve_y+48){
        advance_review(pointer_output);
    }
    if(button==0x110&&state==WL_POINTER_BUTTON_STATE_RELEASED&&locked&&end_hover)request_end();
}
static void pointer_axis(void *d,struct wl_pointer *p,uint32_t time,uint32_t axis,wl_fixed_t value){
    (void)d;(void)p;(void)time;
    if (axis != WL_POINTER_AXIS_VERTICAL_SCROLL || !locked || !reviewed || !pointer_output ||
        alternate_screen || end_pending || pointer_y < TERMINAL_TOP ||
        pointer_y >= pointer_output->height - 60) return;
    wheel_delta -= wl_fixed_to_double(value);
    int lines = (int)(wheel_delta / 10);
    wheel_delta -= lines * 10;
    scroll_history(lines);
}
static void pointer_frame(void *d,struct wl_pointer *p){(void)d;(void)p;}
static void pointer_source(void *d,struct wl_pointer *p,uint32_t source){(void)d;(void)p;(void)source;}
static void pointer_stop(void *d,struct wl_pointer *p,uint32_t time,uint32_t axis){(void)d;(void)p;(void)time;if(axis==WL_POINTER_AXIS_VERTICAL_SCROLL)wheel_delta=0;}
static void pointer_discrete(void *d,struct wl_pointer *p,uint32_t axis,int32_t discrete){(void)d;(void)p;(void)axis;(void)discrete;}
static const struct wl_pointer_listener pointer_listener={.enter=pointer_enter,.leave=pointer_leave,.motion=pointer_motion,.button=pointer_button,.axis=pointer_axis,.frame=pointer_frame,.axis_source=pointer_source,.axis_stop=pointer_stop,.axis_discrete=pointer_discrete};
static void capabilities(void *d,struct wl_seat *s,uint32_t caps){
    (void)d;
    if((caps&WL_SEAT_CAPABILITY_KEYBOARD)&&!keyboard){keyboard=wl_seat_get_keyboard(s);wl_keyboard_add_listener(keyboard,&keyboard_listener,NULL);}
    if((caps&WL_SEAT_CAPABILITY_POINTER)&&!pointer){pointer=wl_seat_get_pointer(s);wl_pointer_add_listener(pointer,&pointer_listener,NULL);}
}
static void seat_name(void *d,struct wl_seat *s,const char *name){(void)d;(void)s;(void)name;}
static const struct wl_seat_listener seat_listener={capabilities,seat_name};
static void configure(void *data,struct ext_session_lock_surface_v1 *s,uint32_t serial,uint32_t width,uint32_t height){
    struct output *out=data;
    if (width < 64 || height < 64 || width > 8192 || height > 8192) fail("unsupported output geometry");
    out->width=width;out->height=height;out->can_review=false;
    cancel_frame(out);
    ext_session_lock_surface_v1_ack_configure(s,serial);
    resize_terminal();
    if (!reviewed) refresh_review_layout();
    out->needs_paint = true;
    paint(out);dirty=true;
}
static const struct ext_session_lock_surface_v1_listener surface_listener={configure};
static void make_surface(struct output *out){out->width=out->height=0;out->surface=wl_compositor_create_surface(compositor);out->lock_surface=ext_session_lock_v1_get_lock_surface(lock,out->surface,out->output);ext_session_lock_surface_v1_add_listener(out->lock_surface,&surface_listener,out);}
static void global(void *d,struct wl_registry *reg,uint32_t name,const char *interface,uint32_t version){
    (void)d;
    if(!strcmp(interface,wl_compositor_interface.name))compositor=wl_registry_bind(reg,name,&wl_compositor_interface,4);
    else if(!strcmp(interface,wl_shm_interface.name))shm=wl_registry_bind(reg,name,&wl_shm_interface,1);
    else if(!strcmp(interface,wl_seat_interface.name)&&!seat){seat=wl_registry_bind(reg,name,&wl_seat_interface,version<7?version:7);wl_seat_add_listener(seat,&seat_listener,NULL);}
    else if(!strcmp(interface,ext_session_lock_manager_v1_interface.name))manager=wl_registry_bind(reg,name,&ext_session_lock_manager_v1_interface,1);
    else if(!strcmp(interface,wl_output_interface.name))for(int i=0;i<MAX_OUTPUTS;i++)if(!outputs[i].output){outputs[i].name=name;outputs[i].output=wl_registry_bind(reg,name,&wl_output_interface,1);if(lock)make_surface(&outputs[i]);break;}
}
static void remove_global(void *d,struct wl_registry *reg,uint32_t name){
    (void)d;(void)reg;
    for(int i=0;i<MAX_OUTPUTS;i++)if(outputs[i].name==name){
        struct output *out = &outputs[i];
        if (pointer_output == out) {
            pointer_output = NULL;
            end_hover = approve_hover = cancel_hover = false;
        }
        if (keyboard_output == out) {
            keyboard_output = NULL;
            repeating = false;
        }
        cancel_frame(out);
        if(out->lock_surface)ext_session_lock_surface_v1_destroy(out->lock_surface);
        if(out->surface)wl_surface_destroy(out->surface);
        wl_output_destroy(out->output);
        memset(out,0,sizeof(*out));
        resize_terminal();
        if (!reviewed) refresh_review_layout();
        dirty = true;
        break;
    }
}
static const struct wl_registry_listener registry_listener={global,remove_global};
static void secure(void *d,struct ext_session_lock_v1 *l){
    (void)d;(void)l;locked=true;dirty=true;
    if(write(4,"READY\n",6)!=6)exiting=true;
}
static void rejected(void *d,struct ext_session_lock_v1 *l){(void)d;(void)l;exiting=true;}
static const struct ext_session_lock_v1_listener lock_listener={secure,rejected};
static void release_surface(void) {
    if(locked)ext_session_lock_v1_unlock_and_destroy(lock);
    else if(lock)ext_session_lock_v1_destroy(lock);
    lock=NULL;locked=false;
    keyboard_output=pointer_output=NULL;
    repeating=false;
    end_hover=approve_hover=cancel_hover=false;
    for(int i=0;i<MAX_OUTPUTS;i++)if(outputs[i].surface){
        cancel_frame(&outputs[i]);
        ext_session_lock_surface_v1_destroy(outputs[i].lock_surface);
        wl_surface_destroy(outputs[i].surface);outputs[i].lock_surface=NULL;outputs[i].surface=NULL;
    }
    wl_display_flush(display);wl_display_roundtrip(display);
}
static void acquire_surface(void) {
    lock=ext_session_lock_manager_v1_lock(manager);ext_session_lock_v1_add_listener(lock,&lock_listener,NULL);
    for(int i=0;i<MAX_OUTPUTS;i++)if(outputs[i].output)make_surface(&outputs[i]);
}
static void invalidate_cache(void) {
    pid_t pid=fork();
    if(!pid){close_range(3,UINT_MAX,0);execl("/usr/bin/sudo","sudo","-K",(char *)NULL);_exit(126);}
    if(pid>0){int status;while(waitpid(pid,&status,0)<0 && errno==EINTR){}}
}
int main(int argc,char **argv){
    char *context=NULL;
    if(getuid()<1000||getuid()!=geteuid()||getcon(&context)||strcmp(context,CONTEXT))fail("prepared administrator subject required");
    freecon(context);signal(SIGTERM,stop);signal(SIGINT,stop);signal(SIGPIPE,SIG_IGN);
    signal(SIGUSR1,pause_signal);signal(SIGUSR2,resume_signal);
    signal(SIGURG,cache_signal);
    if(argc==2&&!strcmp(argv[1],"--console")){console();return 126;}
    if(argc!=1)fail("invalid entry");
    close_range(5, UINT_MAX, 0);
    read_request();request_started=milliseconds();xkb=xkb_context_new(XKB_CONTEXT_NO_FLAGS);if(!xkb)fail("keymap context");
    display=wl_display_connect(NULL);if(!display){perror("Protected display connection");fail("protected display unavailable");}
    struct wl_registry *registry=wl_display_get_registry(display);wl_registry_add_listener(registry,&registry_listener,NULL);
    if(wl_display_roundtrip(display)<0||!compositor||!shm||!manager||!seat)fail("protected protocols unavailable");
    acquire_surface();
    while(!exiting&&!interrupted){
        static time_t heartbeat;
        time_t now=time(NULL);
        if(heartbeat!=now){heartbeat=now;if(write(4,"LIVE\n",5)!=5)exiting=true;}
        if(cache_requested){
            cache_requested=0;
            if(input_length){interrupted=1;break;}
            clear_history(NULL);
            if(child>0)kill(child,SIGURG);
            invalidate_cache();
        }
        if(pause_requested && !paused){
            repeating=false;
            if(input_length){interrupted=1;break;}
            clear_history(NULL);
            end_pending=false;
            pause_requested=0;if(child>0)kill(child,SIGURG);invalidate_cache();release_surface();paused=true;
            if(write(4,"PAUSED\n",7)!=7)exiting=true;
        }
        if(resume_requested && paused){resume_requested=0;paused=false;acquire_surface();dirty=true;}
        if(repeating&&!paused&&milliseconds()>=repeat_due){
            synthesizing_repeat=true;key(NULL,keyboard,0,0,repeat_code,WL_KEYBOARD_KEY_STATE_PRESSED);synthesizing_repeat=false;
            repeat_due=milliseconds()+1000/repeat_rate;
        }
        if(!reviewed && milliseconds()-request_started>=REVIEW_TIMEOUT_MS)
            for(int i=0;i<MAX_OUTPUTS;i++)if(outputs[i].can_review){dirty=true;break;}
        if(dirty){
            for(int i=0;i<MAX_OUTPUTS;i++)if(outputs[i].surface)outputs[i].needs_paint=true;
            dirty=false;
        }
        for(int i=0;i<MAX_OUTPUTS;i++)if(outputs[i].surface)paint(&outputs[i]);
        while(wl_display_prepare_read(display)!=0)if(wl_display_dispatch_pending(display)<0)goto done;
        wl_display_flush(display);
        struct pollfd fds[2] = {
            {wl_display_get_fd(display), POLLIN, 0},
            {pty_fd, POLLIN | (!paused && input_length ? POLLOUT : 0), 0},
        };
        int count=poll(fds,pty_fd>=0?2:1,repeating?16:100);
        if(count<0){wl_display_cancel_read(display);if(errno==EINTR)continue;break;}
        if(fds[0].revents&POLLIN){if(wl_display_read_events(display)<0)break;wl_display_dispatch_pending(display);}else wl_display_cancel_read(display);
        if(fds[0].revents&(POLLERR|POLLHUP))break;
        if(pty_fd>=0 && (fds[1].revents&(POLLIN|POLLHUP))) read_pty();
        if(!paused && !interrupted && pty_fd>=0 && (fds[1].revents&POLLOUT)) flush_terminal_input();
    }
done:
    /* The root owner tears down the private workload and cache after return.
     * A compositor disconnect never starts or exports another terminal. */
    invalidate_cache();
    release_surface();
    wl_display_flush(display);wl_display_roundtrip(display);wl_display_disconnect(display);
    explicit_bzero(input_queue,sizeof(input_queue));
    if(pty_fd>=0)close(pty_fd);
    clear_history(NULL);
    if(terminal)vterm_free(terminal);
    if(review_text)g_ptr_array_free(review_text,TRUE);
    if(keys)xkb_state_unref(keys);
    if(keymap)xkb_keymap_unref(keymap);
    xkb_context_unref(xkb);
    if(brand_logo)g_object_unref(brand_logo);
    if(grain)cairo_pattern_destroy(grain);
    return locked?0:1;
}
