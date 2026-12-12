/* Focused native renderer regression: no Wayland seat or admission involved.
 * Compile with the generated lock protocol and the terminal's normal libraries.
 * SPDX-License-Identifier: GPL-3.0-only */
#define main administration_entry
#include "../security-center/packaging/application-security/administration/terminal.c"
#undef main
#include <assert.h>

static uint32_t pixel(cairo_surface_t *surface,int col) {
    cairo_surface_flush(surface);
    unsigned char *data=cairo_image_surface_get_data(surface);
    /* Below the glyph baseline, within the cell's background. */
    return *(uint32_t *)(data+(TERMINAL_TOP+CELL_HEIGHT-1)*cairo_image_surface_get_stride(surface)+(TERMINAL_MARGIN+col*CELL_WIDTH+1)*4)&0xffffff;
}
static void feed(const char *text) {
    vterm_input_write(terminal, text, strlen(text));
    vterm_screen_flush_damage(screen);
}

static bool pager_has_text(const char *text) {
    for (int attempt = 0; attempt < 30 && pty_fd >= 0; attempt++) {
        struct pollfd fd = {pty_fd, POLLIN | POLLHUP, 0};
        int ready = poll(&fd, 1, 100);
        if (ready > 0) read_pty();
        char contents[512] = {0};
        size_t used = vterm_screen_get_text(screen, contents, sizeof(contents) - 1,
                                             (VTermRect){0, rows, 0, columns});
        contents[used] = '\0';
        if (strstr(contents, text)) return true;
    }
    return false;
}

static void test_pager(void) {
    char document[] = "/tmp/greyward-admin-pager.XXXXXX";
    int descriptor = mkstemp(document);
    assert(descriptor >= 0);
    FILE *stream = fdopen(descriptor, "w");
    assert(stream);
    for (int i = 1; i <= 50; i++) fprintf(stream, "review row %02d\n", i);
    assert(fclose(stream) == 0);

    rows = 8;
    columns = 40;
    const struct winsize size = {.ws_row=rows, .ws_col=columns};
    const pid_t pager = forkpty(&pty_fd, NULL, NULL, &size);
    assert(pager >= 0);
    if (!pager) {
        setenv("TERM", "xterm-256color", 1);
        setenv("LESS", "", 1);
        setenv("LESSSECURE", "1", 1);
        execl("/usr/bin/less", "less", document, (char *)NULL);
        _exit(127);
    }
    int flags = fcntl(pty_fd, F_GETFL);
    assert(flags >= 0 && fcntl(pty_fd, F_SETFL, flags | O_NONBLOCK) == 0);
    terminal = vterm_new(rows, columns);
    defaults(terminal);
    vterm_set_utf8(terminal, 1);
    vterm_output_set_callback(terminal, output_write, NULL);
    screen = vterm_obtain_screen(terminal);
    vterm_screen_enable_altscreen(screen, 1);
    vterm_screen_set_callbacks(screen, &terminal_callbacks, NULL);
    vterm_screen_reset(screen, 1);

    assert(pager_has_text("review row 01"));
    assert(alternate_screen);
    assert(!terminal_shortcut(XKB_KEY_Page_Down, false, false, false));
    vterm_keyboard_key(terminal, terminal_key(XKB_KEY_Page_Down), 0);
    assert(pager_has_text("review row 12"));
    vterm_keyboard_unichar(terminal, 'q', 0);
    for (int i = 0; i < 30 && pty_fd >= 0; i++) {
        struct pollfd fd = {pty_fd, POLLIN | POLLHUP, 0};
        if (poll(&fd, 1, 100) > 0) read_pty();
    }
    if (pty_fd >= 0) kill(pager, SIGTERM);
    int status;
    assert(waitpid(pager, &status, 0) == pager);
    unlink(document);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(finished && pty_fd == -1 && !history_count && !interrupted);
    clear_history(NULL);
    vterm_free(terminal);
    terminal = NULL;
    screen = NULL;
    finished = false;
}

static void test_interactive_terminal(void) {
    terminal = vterm_new(3, 20);
    defaults(terminal);
    vterm_set_utf8(terminal, 1);
    screen = vterm_obtain_screen(terminal);
    vterm_screen_enable_altscreen(screen, 1);
    vterm_screen_set_callbacks(screen, &terminal_callbacks, NULL);
    vterm_screen_reset(screen, 1);
    feed("first\r\nsecond\r\nthird\r\nfourth");
    assert(history_count == 1);
    scroll_history(1);
    VTermScreenCell cell;
    assert(visible_cell(screen, 0, 0, &cell) && cell.chars[0] == 'f');
    assert(visible_cell(screen, 1, 0, &cell) && cell.chars[0] == 's');
    feed("\r\nfifth");
    assert(history_offset == 2);
    assert(visible_cell(screen, 0, 0, &cell) && cell.chars[0] == 'f');
    assert(terminal_shortcut(XKB_KEY_Return, false, false, false));
    assert(!history_offset); /* Enter was consumed while returning to live view. */

    feed("\033[?1049h");
    assert(alternate_screen);
    feed("alternate\r\nscreen\r\nhas\r\nno history\r\nrows");
    assert(history_count == 2);
    assert(!terminal_shortcut(XKB_KEY_Page_Up, false, true, false));
    feed("\033[?25l");
    assert(!cursor_visible);
    feed("\033[?25h\033[?1049l");
    assert(cursor_visible && !alternate_screen);
    assert(terminal_shortcut(XKB_KEY_Page_Up, false, true, false));
    assert(history_offset == 2);
    assert(terminal_shortcut(XKB_KEY_End, false, true, false));
    assert(!history_offset);
    assert(terminal_key(XKB_KEY_F10) == VTERM_KEY_FUNCTION(10));
    assert(terminal_key(XKB_KEY_KP_Enter) == VTERM_KEY_ENTER);
    assert(terminal_key(XKB_KEY_ISO_Left_Tab) == VTERM_KEY_TAB);
    assert(terminal_shortcut(XKB_KEY_F12, true, false, true));
    reviewed = true;
    assert(terminal_shortcut(XKB_KEY_q, true, true, false));
    assert(end_pending && !exiting);
    assert(terminal_shortcut(XKB_KEY_Escape, false, false, false));
    assert(!end_pending && !exiting);
    reviewed = false;

    feed("\033[3J");
    assert(!history_count && !history_cells && !history_offset);
    cell = (VTermScreenCell){.width = 1};
    for (int i = 0; i < HISTORY_LINES + 5; i++) push_history(1, &cell, NULL);
    assert(history_count == HISTORY_LINES && history_cells == HISTORY_LINES);
    clear_history(NULL);
    VTermScreenCell wide_line[512] = {0};
    for (int i = 0; i < HISTORY_CELLS / 512 + 4; i++) push_history(512, wide_line, NULL);
    assert(history_count == HISTORY_CELLS / 512 && history_cells == HISTORY_CELLS);
    clear_history(NULL);
    paused = true;
    push_history(1, &cell, NULL);
    assert(!history_count);
    paused = false;
    cell.chars[0] = 'Z';
    push_history(1, &cell, NULL);
    VTermScreenCell restored[3];
    assert(pop_history(3, restored, NULL) && restored[0].chars[0] == 'Z');
    assert(restored[1].width == 1 && restored[1].chars[0] == 0);

    int peer;
    assert(openpty(&pty_fd, &peer, NULL, NULL, NULL) == 0);
    outputs[0] = (struct output){.surface=(struct wl_surface *)&outputs[0],.width=1920,.height=1080};
    outputs[1] = (struct output){.surface=(struct wl_surface *)&outputs[1],.width=1024,.height=768};
    keyboard_output = &outputs[1];
    resize_terminal();
    struct winsize size;
    assert(ioctl(peer, TIOCGWINSZ, &size) == 0);
    assert(size.ws_col == (1024 - 2 * TERMINAL_MARGIN) / CELL_WIDTH);
    assert(size.ws_row == (768 - TERMINAL_TOP - 70) / CELL_HEIGHT);
    assert(terminal_shortcut(XKB_KEY_plus, true, true, false));
    int zoomed_columns = columns;
    assert(font_size == CELL_FONT + 2 && zoomed_columns < size.ws_col);
    assert(ioctl(peer, TIOCGWINSZ, &size) == 0 && size.ws_col == zoomed_columns);
    assert(terminal_shortcut(XKB_KEY_0, true, false, false));
    keyboard_output = NULL;
    memset(outputs, 0, sizeof(outputs));
    close(peer);
    close(pty_fd);
    pty_fd = -1;
    clear_history(NULL);
    vterm_free(terminal);
    terminal = NULL;
    screen = NULL;
}

int main(void) {
    VTerm *vt=vterm_new(2,20);defaults(vt);vterm_set_utf8(vt,1);
    VTermScreen *cells=vterm_obtain_screen(vt);vterm_screen_reset(cells,1);
    cairo_surface_t *surface=cairo_image_surface_create(CAIRO_FORMAT_RGB24,300,200);
    cairo_t *cr=cairo_create(surface);
    struct cell_painter painter;
    init_cell_painter(&painter, cr);
    cairo_set_source_rgb(cr,SURFACE_RED/255.0,SURFACE_GREEN/255.0,SURFACE_BLUE/255.0);cairo_paint(cr);
    const char *input="A\033[40mB \033[0mC\033[7mD\033[0m\033[44m\033[K";
    vterm_input_write(vt,input,strlen(input));vterm_screen_flush_damage(cells);
    for(int col=0;col<20;col++)draw_cell(cr,&painter,cells,0,col);
    assert(pixel(surface,0)==0x0a0c0f); /* Default text preserves canvas. */
    assert(pixel(surface,1)==0);       /* Explicit ANSI black retained. */
    assert(pixel(surface,2)==0);       /* Space background retained. */
    assert(pixel(surface,3)==0x0a0c0f); /* SGR reset returns to obsidian. */
    assert(pixel(surface,4)==0xdce2e5); /* Reverse video retained. */
    assert(pixel(surface,5)==pixel(surface,19)&&pixel(surface,5)!=0x0a0c0f);
    assert(((pixel(surface,5)>>16)&255)>100); /* Readable themed ANSI blue. */
    vterm_input_write(vt,"\033[0m\033[2J",8);vterm_screen_flush_damage(cells);
    cairo_set_source_rgb(cr,SURFACE_RED/255.0,SURFACE_GREEN/255.0,SURFACE_BLUE/255.0);cairo_paint(cr);
    for(int col=0;col<20;col++)draw_cell(cr,&painter,cells,0,col);
    assert(pixel(surface,0)==0x0a0c0f&&pixel(surface,19)==0x0a0c0f);
    /* Default cells also preserve a textured material, not flat rectangles. */
    cairo_set_source_rgb(cr,.1,.2,.3);cairo_paint(cr);
    draw_cell(cr,&painter,cells,0,0);assert(pixel(surface,0)==0x19334c);
    const char *true_color="\033[48;2;18;52;86mX";
    vterm_input_write(vt,true_color,strlen(true_color));vterm_screen_flush_damage(cells);
    draw_cell(cr,&painter,cells,0,5);assert(pixel(surface,5)==0x123456);
    cairo_set_source_rgb(cr,0,0,0);cairo_paint(cr);
    logo(cr,20,10,58);assert(brand_logo&&cairo_status(cr)==CAIRO_STATUS_SUCCESS);
    cairo_surface_flush(surface);
    int visible=0;
    for(int y=10;y<68;y++)for(int x=20;x<78;x++){
        uint32_t value=*(uint32_t *)(cairo_image_surface_get_data(surface)+y*cairo_image_surface_get_stride(surface)+x*4)&0xffffff;
        if(value>0x303030)visible++;
    }
    assert(visible>400); /* Canonical artwork really paints at the requested size. */
    g_object_unref(brand_logo);brand_logo=NULL;
    destroy_cell_painter(&painter);
    cairo_destroy(cr);cairo_surface_destroy(surface);vterm_free(vt);
    test_interactive_terminal();
    test_pager();
    puts("Administration terminal: ANSI rendering, protected shortcuts, alternate screen, bounded history, PTY resize and interactive less PASS");
    return 0;
}
