#pragma once
#include <stdbool.h>
#include <stdint.h>

#define LEITNER_DOBOZ 5

static inline bool leitner_esedekes(uint8_t doboz, uint16_t kor) {
    if(doboz >= LEITNER_DOBOZ) doboz = LEITNER_DOBOZ - 1;
    return (kor % (1u << doboz)) == 0;
}

static inline uint8_t leitner_lep(uint8_t doboz, bool tudta) {
    if(!tudta) return 0;
    return doboz + 1 < LEITNER_DOBOZ ? doboz + 1 : LEITNER_DOBOZ - 1;
}
