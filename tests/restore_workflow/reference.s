 SECTION code,code
 ORG $1000
fixture_entry:
 lea shared_word(pc),a0
 lea shared_word(pc),a1
 rts
shared_word:
 dc.w $1234
