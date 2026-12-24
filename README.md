# ExploitsFromHeaven Zine #1
## Author: Muzaffer Umut ŞAHİN <mailatmayinlutfen@gmail.com>

### Example Usage:

```c
extern void* BlockLoader(char* FileName, uint32_t hashOfFunc);

#define PUTS_ROR13 0xe3a01db3

int main(){
    void(*pputs)(char* s) = BlockLoader("libc.so",PUTS_ROR13);
    if (!pputs){
        return -1;
    }
    pputs("yooo");
    return 0;
}
```