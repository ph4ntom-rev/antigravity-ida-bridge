/* v7.0.0 live smoke fixture: struct member access, xor/ret idiom, patch target.
 * x86_64-w64-mingw32-gcc v7_fixture.c -O1 -g -fno-inline -o v7_fixture.exe */
struct v7_obj { int a; int b; long long c; };
int v7_get_b(struct v7_obj *o) { return o->b; }
void v7_set_c(struct v7_obj *o, long long v) { o->c = v; }
int v7_zero(void) { return 0; }
int main(void) { struct v7_obj o = {1, 2, 3}; v7_set_c(&o, 9); return v7_get_b(&o) + v7_zero(); }
