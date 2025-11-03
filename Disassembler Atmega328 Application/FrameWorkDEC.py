import FrameWorkBIN as fbin

def BIN_TO_DEC(bin_code):
    res = 0
    for i in bin_code:
        res *= 2
        res += int(i)
    return res

def HEX_TO_DEC(hex_code):
    res = 0
    for i in hex_code:
        res *= 16
        if i == 'A':
            res += 10
        elif i == 'B':
            res += 11
        elif i == 'C':
            res += 12
        elif i == 'D':
            res += 13
        elif i == 'E':
            res += 14
        elif i == 'F':
            res += 15
        else:
            res += int(i)
    return res

def DEC_TO_HEX(dec_code):
    res = ''
    while dec_code > 0:
        remain = dec_code % 16
        if remain == 15: res += 'F'
        elif remain == 14: res += 'E'
        elif remain == 13: res += 'D'
        elif remain == 12: res += 'C'
        elif remain == 11: res += 'B'
        elif remain == 10: res += 'A'
        else: res += str(remain)
        dec_code //= 16
    return res[::-1]