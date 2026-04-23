import jwt from 'jsonwebtoken'
import User from '../Models/user.model';

const getCookieOptions=(req)=>{
    // const isProduction=process.env.NODE_ENV==="production"
    const origin=req.get("origin" || "")
    const isCrossSite = /^https:\/\/.+\.vercel\.app$/.test(origin);


    return {
        httpOnly:true,
        sameSite:isCrossSite ? 'none' :true ,
        secure:isCrossSite,

        maxAge:7*24*60*60*1000 
    }
}

/**
 * @desc Register a new user 
 * @rouute POST /api/auth/register
 * @access Public 
 * @returns 
 * @body {username,password}
 */

export async function resgiter(req,res){

    const {username,password}=req.body ;

    const isUserAlreadyExists=await User.findOne({username})

    if(isUserAlreadyExists){
        return res.status(400).json({
            message:"user with this username already exists",
            success:false,
            err:"User already exists"
        })
    }

    const user=await User.create({username,password})

    const token=jwt.sign({
        id:user._id,
        username:user.username,

    },process.env.JWT_SECRET,{
        expiresIn:"7d"
    })

    res.cookie("token",token,getCookieOptions(req))

    res.status(201).json({
        message:"user registered successfully",
        success:true,
        user:{
            id:user._id,
            username:user.username
        }
    })
}


/**
 * @desc Login user and return JWT token
 * @route POST /api/auth/login
 * @access Public
 * @body { username, password }
 */
export async function login(req,res){

    const {username,password}=req.body ;

    const user=await User.findOne({username})


    if(!user){
        return res.status(400).json({
            message:"invalid username or password",
            success:false,
            err:"User not found "
        })
    }

    const isPasswordMatch=await user.comparePassword(password)

    if(!isPasswordMatch){
        return res.status(400).json({
            message:"invalid username or password",
            success:false,
            err:"Incorrect password"
        })
    }

    const token=jwt.sign({
        id:user._id,
        username:user.username,
    },process.env.JWT_SECRET,{expiresIn:"7d"})

    res.cookie("token",token,getCookieOptions(req))


    res.status(200).json({
        message:"login successfull",
        success:true,
        user:{
            id:user._id ,
            username:user.username
        }
    })
}

/**
 * @desc Logout user by clearing the token cookie
 * @route POST /api/auth/logout
 * @access Public
 */
export async function logout(req,res){
    res.clearCookie("token",getCookieOptions(req))          

    res.status(200).json({
        message:"logout successful",
        success:true,
    })
}   

export async function getMe(req,res){
        const userId=req.user.id ;

        const user=await User.findById(userId).select("-password")

        if(!user){
            return res.status(404).json({
                message:"User not found",
                success:false,
                err:"user not found"
            })
        }

        res.status(200).json({
            message:"user details fetched successfully",
            success:true,
            user 
        })
}
