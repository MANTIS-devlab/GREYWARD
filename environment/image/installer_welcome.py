"""Embedded in the Fedora 45 graphical hub. No daemon or user profile on Private."""
def greyward_welcome(parent):
    from pathlib import Path
    import math
    import cairo
    from gi.repository import Gtk, Gdk, GLib, GdkPixbuf, Pango

    # No user input (including language) may supply a command or package name.
    marker = Path("/run/greyward-managed")
    marker.unlink(missing_ok=True)
    dialog = Gtk.Dialog(title="GREYWARD", modal=True, decorated=False, resizable=False)
    if isinstance(parent, Gtk.Window):
        dialog.set_transient_for(parent)
    dialog.set_position(Gtk.WindowPosition.CENTER_ON_PARENT)
    dialog.set_name("gw-welcome")
    css = Gtk.CssProvider()
    css.load_from_data(b"""
    #gw-welcome, #gw-welcome * { font-family: Inter, Cantarell, sans-serif; font-size: 15px;
        text-shadow: none; box-shadow: none; color: #d3dae0; }
    #gw-welcome { background: #171a1e; border: 1px solid #515963; }
    #gw-welcome button { background: #22262b; border: 1px solid #40474f;
        border-radius: 9px; padding: 9px 16px; }
    #gw-welcome button:hover { background: #2a3036; border-color: #77828c; }
    #gw-welcome button:active { background: #15181b; }
    #gw-welcome button:focus { outline: 2px solid #a8c9dd; outline-offset: 3px; }
    #gw-welcome button.choice { padding: 18px 20px 20px; }
    #gw-welcome button:checked { border-color: #b7cfde; background: linear-gradient(116deg,#303e49,#263038); }
    #gw-welcome button:checked:hover { background: #33434e; }
    #gw-welcome #advance { background: #dfebf1; color: #11191f; padding: 11px 22px; border-color: #e2edf3; }
    #gw-welcome #advance label { color:#11191f; font-weight: bold; }
    #gw-welcome #advance:hover { background: #fff; }
    #gw-welcome #advance:active { background: #b4c6cf; }
    #gw-welcome #lang { background: rgba(15,18,22,.75); border-color: #586168; padding: 5px 11px; }
    #gw-welcome #lang:hover { background: #303943; }
    #gw-welcome #title { font-size: 29px; font-weight: 700; color: #f3f6f7; }
    #gw-welcome #caption { font-size: 19px; font-weight: 700; color: #f0f3f5; }
    #gw-welcome #hint { font-size: 13px; color: #bac5cd; }
    #gw-welcome #mark { font-weight: bold; font-size: 12px; letter-spacing: 2px; color: #becbd4; }
    """)
    screen = dialog.get_screen()
    Gtk.StyleContext.add_provider_for_screen(screen, css, Gtk.STYLE_PROVIDER_PRIORITY_USER + 1)

    def gradient(ctx, x, y, x2, y2, *colors):
        g = cairo.LinearGradient(x, y, x2, y2)
        for i, rgb in enumerate(colors):
            g.add_color_stop_rgb(i / (len(colors)-1), *[v/255 for v in bytes.fromhex(rgb)])
        ctx.set_source(g)

    def mountains(area, ctx):
        # Cut layers of satin graphite. All paths are composed at native resolution.
        ctx.scale(area.get_allocated_width()/772, area.get_allocated_height()/148)
        gradient(ctx, 210, 140, 755, 8, "1b2025", "35414a", "94a3aa")
        ctx.paint()
        for light, dark, points in (
            ("76858d", "394650", [(325,145),(456,80),(504,89),(634,31),(689,48),(772,17)]),
            ("52616b", "202933", [(345,148),(466,102),(531,109),(622,69),(645,74),(724,42),(772,58)]),
            ("39464f", "171b21", [(460,148),(560,106),(594,113),(669,78),(699,86),(772,65)]),
            ("20272e", "101418", [(499,148),(660,112),(687,117),(772,90)])):
            gradient(ctx, 0, 40, 0, 155, light, dark)
            ctx.move_to(*points[0])
            for point in points[1:]:
                ctx.line_to(*point)
            ctx.line_to(772, 150)
            ctx.line_to(0, 150)
            ctx.fill()
        fade = cairo.LinearGradient(330, 0, 690, 0)
        fade.add_color_stop_rgba(0, .105, .121, .139, 1)
        fade.add_color_stop_rgba(1, .105, .121, .139, 0)
        ctx.set_source(fade)
        ctx.paint()

    def emblem(area, ctx, fleet):
        ctx.set_line_join(cairo.LINE_JOIN_ROUND)
        ctx.set_line_cap(cairo.LINE_CAP_ROUND)
        ctx.set_line_width(1.3)

        def shape(light, dark, *points):
            gradient(ctx, 6, 3, 43, 46, light, dark)
            ctx.move_to(*points[0])
            for point in points[1:]:
                ctx.line_to(*point)
            ctx.close_path()
            ctx.fill()

        if fleet:
            shape("b2c7d7","637e90",(21,17),(39,10),(50,15),(50,39),(32,46),(21,42))
            shape("637787","324453",(39,10),(50,15),(50,39),(39,35))
            shape("f1f5f7","8ea7b8",(2,10),(21,3),(21,38),(2,45))
            shape("a4bbc8","445967",(21,3),(32,8),(32,43),(21,38))
            for x, y, n in [(6,14,4),(24,11,4),(35,18,3),(42,18,3)]:
                ctx.set_source_rgb(.14,.20,.25)
                for i in range(n):
                    ctx.move_to(x,y+6*i)
                    ctx.rel_line_to(11 if x==6 else 4, -4 if x==6 else (-1.5 if x==35 else 1.5))
                ctx.stroke()
        else:
            shape("dae5e9","637f94",(18,34),(28,34),(30,41),(36,43),(36,44),(9,44),(9,43),(16,41))
            gradient(ctx, 2, 4, 39, 38, "f3f7fa","8a9fac")
            ctx.rectangle(2,6,42,30)
            ctx.fill()
            gradient(ctx, 5, 6, 38, 30, "475e71","132331")
            ctx.rectangle(4,8,38,24)
            ctx.fill()
            shape("9aaebc","4b6275",(4,30),(16,19),(23,23),(34,15),(42,20),(42,32),(4,32))
            shape("253541","11202d",(4,32),(26,21),(42,26),(42,32))
            shape("edf3f7","88a2b3",(38,19),(50,24),(49,35),(45,42),(38,46),(31,42),(27,35),(26,24))
            shape("839bab","435b6c",(38,22),(47,26),(46,35),(43,40),(38,43))
            ctx.set_source_rgb(.1,.17,.22)
            ctx.set_line_width(2)
            ctx.move_to(33,32)
            ctx.rel_line_to(3.5,3.5)
            ctx.rel_line_to(7,-8)
            ctx.stroke()

    def label(name):
        x = Gtk.Label(xalign=0)
        x.set_name(name)
        return x

    def stack(space=0):
        return Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=space)

    root = dialog.get_content_area()
    root.set_border_width(0)
    root.set_spacing(0)
    hero = Gtk.Overlay()
    landscape = Gtk.DrawingArea()
    landscape.set_size_request(752, 146)
    landscape.connect("draw", mountains)
    hero.add(landscape)
    heading = stack(12)
    heading.set_border_width(26)
    brand = Gtk.Box(spacing=10)
    path = "/usr/share/anaconda/pixmaps/greyward-anaconda-logo.png"
    mark = GdkPixbuf.Pixbuf.new_from_file_at_scale(path, 38, 38, True)
    brand.pack_start(Gtk.Image.new_from_pixbuf(mark), False, False, 0)
    name = label("mark")
    name.set_text("GREYWARD")
    brand.pack_start(name, False, False, 0)
    lang = Gtk.Button(valign=Gtk.Align.CENTER)
    lang.set_name("lang")
    brand.pack_end(lang, False, False, 0)
    heading.add(brand)
    title = label("title")
    heading.add(title)
    hero.add_overlay(heading)
    root.pack_start(hero, False, False, 0)
    body = stack(22)
    body.set_border_width(26)
    root.add(body)
    tiles = Gtk.Box(homogeneous=True, spacing=16)
    body.add(tiles)
    footer = Gtk.Box(spacing=12)
    body.add(footer)
    note = label("hint")
    note.set_line_wrap(True)
    note.set_max_width_chars(47)
    footer.pack_start(note, True, True, 0)
    advance = Gtk.Button()
    advance.set_name("advance")
    footer.pack_end(advance, False, False, 0)
    advance.connect("clicked", lambda *_: dialog.response(Gtk.ResponseType.OK))
    options = []
    french = GLib.get_language_names()[0].startswith("fr")

    def refresh(*_):
        managed = options[1][0].get_active()
        title.set_text("Bienvenue sur GREYWARD" if french else "Welcome to GREYWARD")
        lang.set_label("EN" if french else "FR")
        lang.get_accessible().set_name("English" if french else "Français")
        for index, (button, detail, dot) in enumerate(options):
            message = (("Vous gérez ce PC vous-même. Aucun composant de gestion à distance ne sera installé.",
                        "You control this computer. No remote management software will be installed."),
                       ("Associez ce PC à votre organisation avec GREYWARD CORE. Son équipe pourra gérer ce poste.",
                        "Pair this computer with GREYWARD CORE so your organization can manage it."))[index]
            detail.set_text(message[0 if french else 1])
            button.get_accessible().set_description(detail.get_text())
            dot.queue_draw()
        if managed:
            note.set_text("L’appairage commencera à la première connexion." if french else
                          "Pairing starts when you first sign in.")
        else:
            note.set_text("Recommandé pour un ordinateur personnel." if french else
                          "Recommended for personal use.")
        advance.set_label(("Continuer" if french else "Continue") + (" · Managed" if managed else " · Private"))

    def indicator(area, ctx, button):
        ctx.set_line_width(1.5)
        ctx.set_source_rgb(.78,.87,.94) if button.get_active() else ctx.set_source_rgb(.48,.53,.58)
        ctx.arc(11,11,8,0,2*math.pi)
        ctx.stroke()
        if button.get_active():
            ctx.arc(11,11,4.5,0,2*math.pi)
            ctx.fill()

    for index, text in enumerate(("Private", "Managed")):
        tile = Gtk.RadioButton.new_from_widget(options[0][0] if options else None)
        tile.set_mode(False)
        tile.get_style_context().add_class("choice")
        tile.get_accessible().set_name(text)
        box = stack(9)
        top = Gtk.Box()
        icon = Gtk.DrawingArea()
        icon.set_size_request(54, 50)
        icon.connect("draw", emblem, index)
        top.pack_start(icon, False, False, 0)
        dot = Gtk.DrawingArea(valign=Gtk.Align.START)
        dot.set_size_request(22,22)
        dot.connect("draw", indicator, tile)
        top.pack_end(dot, False, False, 0)
        box.add(top)
        caption = label("caption")
        caption.set_text(text)
        box.add(caption)
        detail = label("detail")
        detail.set_line_wrap(True)
        detail.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        detail.set_max_width_chars(31)
        detail.set_yalign(0)
        box.add(detail)
        tile.add(box)
        tiles.add(tile)
        options.append((tile, detail, dot))

    def toggle(*_):
        nonlocal french
        french = not french
        refresh()

    lang.connect("clicked", toggle)
    for tile, _, _ in options:
        tile.connect("toggled", refresh)
    refresh()
    dialog.show_all()
    advance.grab_focus()
    try:
        while True:
            if dialog.run() == Gtk.ResponseType.OK:
                if options[1][0].get_active():
                    try:
                        with marker.open("x", encoding="ascii") as output:
                            output.write("managed\n")
                    except OSError:
                        marker.unlink(missing_ok=True)
                        note.set_text("Choix non enregistré. Réessayez." if french else "Could not save your choice. Try again.")
                        continue
                break
            options[0][0].set_active(True)
    finally:
        dialog.destroy()
        Gtk.StyleContext.remove_provider_for_screen(screen, css)
