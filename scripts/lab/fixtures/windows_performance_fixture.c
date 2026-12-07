/* Repository-owned inert EXE. No network, credential access or host enumeration. */
#include <windows.h>
#include <stdio.h>
int main(void) {
    FILE *file = fopen("owned-performance-fixture.txt", "wb");
    if (file) { fputs("OWNED PERFORMANCE FIXTURE FILE; NEVER USER DATA\n", file); fclose(file); }
    puts("OWNED PERFORMANCE FIXTURE STARTED"); fflush(stdout);
    HWND window = CreateWindowW(L"STATIC", L"ARTEX owned remote performance fixture",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 560, 180, NULL, NULL, NULL, NULL);
    if (!window) return 2;
    MSG message;
    while (GetMessageW(&message, NULL, 0, 0) > 0) { TranslateMessage(&message); DispatchMessageW(&message); }
    return 0;
}
