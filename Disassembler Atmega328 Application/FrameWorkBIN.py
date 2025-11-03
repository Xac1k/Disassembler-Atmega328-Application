import FrameWorkDEC as fdec

def AND(code, MASK):
    code = code[::-1]
    MASK = MASK[::-1]

    res = ''
    for idx in range(0, len(code), 1):
        MASK_bit = MASK[idx] if idx < len(MASK) else '0'
        if code[idx] == '1' and MASK_bit == '1':
            res += '1'
        else:
            res += '0'

    return res[::-1]

def XOR(code, MASK):
    code = code[::-1]
    MASK = MASK[::-1]

    temp = ''
    for idx in range(0, len(code), 1):
        MASK_bit = MASK[idx] if idx < len(MASK) else '0'
        if code[idx] == '1' and MASK_bit == '1':
            temp += '0'
        elif code[idx] == '0' and MASK_bit == '0':
            temp += '0'
        else:
            temp += '1'

    res = ''
    find_worth_bit = False
    for letter in temp[::-1]:
        if letter == '1':
            find_worth_bit = True
        if find_worth_bit:
            res += letter

    if not find_worth_bit:
        res = '0'

    return res

def NOT(bin_code):
    return XOR(bin_code, '11111111')

def HEX_TO_BIN(hex_code_user):
    code_dec = fdec.HEX_TO_DEC(hex_code_user)
    res = ''
    while code_dec > 0:
        bit = code_dec % 2
        code_dec //= 2
        res += str(bit)
    return res[::-1]

def BIN_TO_HEX(bin_code_user):
    return fdec.DEC_TO_HEX(fdec.BIN_TO_DEC(bin_code_user))