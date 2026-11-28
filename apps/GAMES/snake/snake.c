#include <furi.h>
#include <gui/gui.h>
#include <input/input.h>
#include <notification/notification_messages.h>
#include <stdlib.h>

// Play field is 128x64. We use an 8px grid -> 16 columns x 8 rows.
#define CELL 8
#define COLS (128 / CELL) // 16
#define ROWS (64 / CELL)  // 8
#define MAX_LEN (COLS * ROWS)

typedef enum {
    DirUp,
    DirDown,
    DirLeft,
    DirRight,
} Direction;

typedef enum {
    StateRunning,
    StateGameOver,
} GameState;

typedef struct {
    int8_t x;
    int8_t y;
} Point;

typedef struct {
    Point body[MAX_LEN];
    uint16_t length;
    Direction dir;
    Direction next_dir;
    Point food;
    uint16_t score;
    GameState state;
    FuriMutex* mutex;
} SnakeGame;

static void snake_place_food(SnakeGame* game) {
    // Pick a random cell that is not occupied by the snake.
    while(true) {
        Point p = {rand() % COLS, rand() % ROWS};
        bool on_snake = false;
        for(uint16_t i = 0; i < game->length; i++) {
            if(game->body[i].x == p.x && game->body[i].y == p.y) {
                on_snake = true;
                break;
            }
        }
        if(!on_snake) {
            game->food = p;
            return;
        }
    }
}

static void snake_reset(SnakeGame* game) {
    game->length = 3;
    game->body[0] = (Point){COLS / 2, ROWS / 2};
    game->body[1] = (Point){COLS / 2 - 1, ROWS / 2};
    game->body[2] = (Point){COLS / 2 - 2, ROWS / 2};
    game->dir = DirRight;
    game->next_dir = DirRight;
    game->score = 0;
    game->state = StateRunning;
    snake_place_food(game);
}

static void snake_step(SnakeGame* game, NotificationApp* notifications) {
    if(game->state != StateRunning) return;

    game->dir = game->next_dir;

    Point head = game->body[0];
    switch(game->dir) {
    case DirUp:
        head.y--;
        break;
    case DirDown:
        head.y++;
        break;
    case DirLeft:
        head.x--;
        break;
    case DirRight:
        head.x++;
        break;
    }

    // Wall collision.
    if(head.x < 0 || head.x >= COLS || head.y < 0 || head.y >= ROWS) {
        game->state = StateGameOver;
        notification_message(notifications, &sequence_error);
        return;
    }

    // Self collision (skip the tail cell, which will move away — unless growing).
    bool eating = (head.x == game->food.x && head.y == game->food.y);
    uint16_t check_len = game->length - (eating ? 0 : 1);
    for(uint16_t i = 0; i < check_len; i++) {
        if(game->body[i].x == head.x && game->body[i].y == head.y) {
            game->state = StateGameOver;
            notification_message(notifications, &sequence_error);
            return;
        }
    }

    // Shift body forward.
    if(eating) {
        if(game->length < MAX_LEN) game->length++;
        game->score++;
        snake_place_food(game);
        notification_message(notifications, &sequence_blink_green_100);
    }

    for(uint16_t i = game->length - 1; i > 0; i--) {
        game->body[i] = game->body[i - 1];
    }
    game->body[0] = head;
}

static void snake_draw_callback(Canvas* canvas, void* ctx) {
    SnakeGame* game = ctx;
    furi_mutex_acquire(game->mutex, FuriWaitForever);

    canvas_clear(canvas);

    // Food as a filled box.
    canvas_draw_box(
        canvas, game->food.x * CELL + 1, game->food.y * CELL + 1, CELL - 2, CELL - 2);

    // Snake body.
    for(uint16_t i = 0; i < game->length; i++) {
        int x = game->body[i].x * CELL;
        int y = game->body[i].y * CELL;
        if(i == 0) {
            canvas_draw_box(canvas, x + 1, y + 1, CELL - 2, CELL - 2);
        } else {
            canvas_draw_frame(canvas, x + 1, y + 1, CELL - 2, CELL - 2);
        }
    }

    if(game->state == StateGameOver) {
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_box(canvas, 24, 20, 80, 26);
        canvas_invert_color(canvas);
        canvas_draw_str_aligned(canvas, 64, 28, AlignCenter, AlignCenter, "GAME OVER");
        char buf[24];
        snprintf(buf, sizeof(buf), "Score: %u", game->score);
        canvas_set_font(canvas, FontSecondary);
        canvas_draw_str_aligned(canvas, 64, 40, AlignCenter, AlignCenter, buf);
        canvas_invert_color(canvas);
    }

    furi_mutex_release(game->mutex);
}

static void snake_input_callback(InputEvent* input_event, void* ctx) {
    FuriMessageQueue* queue = ctx;
    furi_message_queue_put(queue, input_event, FuriWaitForever);
}

int32_t snake_app(void* p) {
    UNUSED(p);

    SnakeGame* game = malloc(sizeof(SnakeGame));
    game->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    snake_reset(game);

    FuriMessageQueue* event_queue = furi_message_queue_alloc(8, sizeof(InputEvent));

    ViewPort* view_port = view_port_alloc();
    view_port_draw_callback_set(view_port, snake_draw_callback, game);
    view_port_input_callback_set(view_port, snake_input_callback, event_queue);

    Gui* gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(gui, view_port, GuiLayerFullscreen);

    NotificationApp* notifications = furi_record_open(RECORD_NOTIFICATION);

    // Game timing: step every 200 ms.
    const uint32_t tick_ms = 200;
    uint32_t last_tick = furi_get_tick();

    bool running = true;
    while(running) {
        InputEvent event;
        FuriStatus status = furi_message_queue_get(event_queue, &event, 30);

        if(status == FuriStatusOk) {
            if(event.type == InputTypePress || event.type == InputTypeRepeat) {
                furi_mutex_acquire(game->mutex, FuriWaitForever);
                switch(event.key) {
                case InputKeyUp:
                    if(game->dir != DirDown) game->next_dir = DirUp;
                    break;
                case InputKeyDown:
                    if(game->dir != DirUp) game->next_dir = DirDown;
                    break;
                case InputKeyLeft:
                    if(game->dir != DirRight) game->next_dir = DirLeft;
                    break;
                case InputKeyRight:
                    if(game->dir != DirLeft) game->next_dir = DirRight;
                    break;
                case InputKeyOk:
                    if(game->state == StateGameOver) snake_reset(game);
                    break;
                case InputKeyBack:
                    running = false;
                    break;
                default:
                    break;
                }
                furi_mutex_release(game->mutex);
            }
        }

        // Fixed-timestep game update.
        uint32_t now = furi_get_tick();
        if((now - last_tick) >= furi_ms_to_ticks(tick_ms)) {
            last_tick = now;
            furi_mutex_acquire(game->mutex, FuriWaitForever);
            snake_step(game, notifications);
            furi_mutex_release(game->mutex);
        }

        view_port_update(view_port);
    }

    view_port_enabled_set(view_port, false);
    gui_remove_view_port(gui, view_port);
    view_port_free(view_port);
    furi_message_queue_free(event_queue);
    furi_record_close(RECORD_NOTIFICATION);
    furi_record_close(RECORD_GUI);
    furi_mutex_free(game->mutex);
    free(game);

    return 0;
}
